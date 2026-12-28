package vault

import (
	"compress/flate"
	"context"
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
	"io"
	"time"
)

// InfectedZipPassword is the standard inert quarantine password applied to
// forensic downloads so samples cannot be executed accidentally on double-click.
// Confidentiality at rest is enforced separately by HNVAULT1 XChaCha20-Poly1305.
const InfectedZipPassword = "infected"

const (
	zipLocalFileHeaderSig  = 0x04034b50
	zipDataDescriptorSig   = 0x08074b50
	zipCentralDirHeaderSig = 0x02014b50
	zipEndOfCentralDirSig  = 0x06054b50
	zipMethodDeflate       = 8
	zipFlagEncrypted       = 1 << 0
	zipFlagDataDescriptor  = 1 << 3
)

var zipCRCTable = crc32.MakeTable(crc32.IEEE)

// zipCryptoWriter implements standard Info-ZIP ZipCrypto stream encryption
// matching internal/threatintel/manager.go's zipCryptoReader.
type zipCryptoWriter struct {
	w    io.Writer
	keys [3]uint32
	n    int64
}

func newZipCryptoWriter(w io.Writer, password []byte) *zipCryptoWriter {
	z := &zipCryptoWriter{
		w:    w,
		keys: [3]uint32{0x12345678, 0x23456789, 0x34567890},
	}
	for _, b := range password {
		z.update(b)
	}
	return z
}

func (z *zipCryptoWriter) update(value byte) {
	z.keys[0] = zipCRCTable[byte(z.keys[0])^value] ^ (z.keys[0] >> 8)
	z.keys[1] += z.keys[0] & 0xff
	z.keys[1] = z.keys[1]*134775813 + 1
	z.keys[2] = zipCRCTable[byte(z.keys[2])^byte(z.keys[1]>>24)] ^ (z.keys[2] >> 8)
}

func (z *zipCryptoWriter) decryptByte() byte {
	temp := z.keys[2] | 2
	return byte((temp * (temp ^ 1)) >> 8)
}

func (z *zipCryptoWriter) Write(p []byte) (int, error) {
	out := make([]byte, len(p))
	for i, plain := range p {
		out[i] = plain ^ z.decryptByte()
		z.update(plain)
	}
	n, err := z.w.Write(out)
	z.n += int64(n)
	return n, err
}

func (z *zipCryptoWriter) writeHeader(checkByte byte) error {
	var hdr [12]byte
	if _, err := rand.Read(hdr[:11]); err != nil {
		return err
	}
	hdr[11] = checkByte
	_, err := z.Write(hdr[:])
	return err
}

// WriteInfectedZip streams the verified plaintext of sha256Hex directly into
// w as a password-"infected" ZipCrypto-encrypted Deflate ZIP archive containing
// a single inert entry named "<sha256>.bin".
func (v *Vault) WriteInfectedZip(ctx context.Context, sha256Hex string, w io.Writer) (int64, error) {
	plainReader, hdr, err := v.OpenPlain(ctx, sha256Hex)
	if err != nil {
		return 0, err
	}
	defer plainReader.Close()

	entryName := hdr.OriginalSHA256 + ".bin"
	modTime, modDate := dosDateTime(time.Unix(hdr.CapturedAtUnix, 0).UTC())
	if hdr.CapturedAtUnix <= 0 {
		modTime, modDate = dosDateTime(time.Now().UTC())
	}
	flags := uint16(zipFlagEncrypted | zipFlagDataDescriptor)

	cw := &countingWriter{w: w}
	// 1. Local File Header (sizes and CRC32 live in the trailing data descriptor).
	var lfh [30]byte
	binary.LittleEndian.PutUint32(lfh[0:4], zipLocalFileHeaderSig)
	binary.LittleEndian.PutUint16(lfh[4:6], 20) // version needed: 2.0 (Deflate + encryption)
	binary.LittleEndian.PutUint16(lfh[6:8], flags)
	binary.LittleEndian.PutUint16(lfh[8:10], zipMethodDeflate)
	binary.LittleEndian.PutUint16(lfh[10:12], modTime)
	binary.LittleEndian.PutUint16(lfh[12:14], modDate)
	binary.LittleEndian.PutUint16(lfh[26:28], uint16(len(entryName)))
	if _, err := cw.Write(lfh[:]); err != nil {
		return cw.n, err
	}
	if _, err := cw.Write([]byte(entryName)); err != nil {
		return cw.n, err
	}

	// 2. 12-byte ZipCrypto encryption header (flag bit 3 -> checkByte = modTime >> 8).
	enc := newZipCryptoWriter(cw, []byte(InfectedZipPassword))
	if err := enc.writeHeader(byte(modTime >> 8)); err != nil {
		return cw.n, err
	}

	// 3. Deflate stream piped through ZipCrypto while computing IEEE CRC32.
	fw, err := flate.NewWriter(enc, flate.DefaultCompression)
	if err != nil {
		return cw.n, err
	}
	crcHash := crc32.NewIEEE()
	uncompSize, err := io.Copy(io.MultiWriter(fw, crcHash), plainReader)
	if err != nil {
		_ = fw.Close()
		return cw.n, err
	}
	if err := fw.Close(); err != nil {
		return cw.n, err
	}
	if err := plainReader.Close(); err != nil {
		return cw.n, err
	}

	crcSum := crcHash.Sum32()
	compSize := uint32(enc.n) // includes the 12-byte ZipCrypto encryption header

	// 4. Data Descriptor.
	var dd [16]byte
	binary.LittleEndian.PutUint32(dd[0:4], zipDataDescriptorSig)
	binary.LittleEndian.PutUint32(dd[4:8], crcSum)
	binary.LittleEndian.PutUint32(dd[8:12], compSize)
	binary.LittleEndian.PutUint32(dd[12:16], uint32(uncompSize))
	if _, err := cw.Write(dd[:]); err != nil {
		return cw.n, err
	}

	// 5. Central Directory Header.
	cdOffset := uint32(cw.n)
	var cdh [46]byte
	binary.LittleEndian.PutUint32(cdh[0:4], zipCentralDirHeaderSig)
	binary.LittleEndian.PutUint16(cdh[4:6], 20) // version made by
	binary.LittleEndian.PutUint16(cdh[6:8], 20) // version needed
	binary.LittleEndian.PutUint16(cdh[8:10], flags)
	binary.LittleEndian.PutUint16(cdh[10:12], zipMethodDeflate)
	binary.LittleEndian.PutUint16(cdh[12:14], modTime)
	binary.LittleEndian.PutUint16(cdh[14:16], modDate)
	binary.LittleEndian.PutUint32(cdh[16:20], crcSum)
	binary.LittleEndian.PutUint32(cdh[20:24], compSize)
	binary.LittleEndian.PutUint32(cdh[24:28], uint32(uncompSize))
	binary.LittleEndian.PutUint16(cdh[28:30], uint16(len(entryName)))
	// Local header offset = 0 (bytes 42:46)
	if _, err := cw.Write(cdh[:]); err != nil {
		return cw.n, err
	}
	if _, err := cw.Write([]byte(entryName)); err != nil {
		return cw.n, err
	}
	cdSize := uint32(len(cdh) + len(entryName))

	// 6. End of Central Directory Record.
	var eocd [22]byte
	binary.LittleEndian.PutUint32(eocd[0:4], zipEndOfCentralDirSig)
	binary.LittleEndian.PutUint16(eocd[8:10], 1)
	binary.LittleEndian.PutUint16(eocd[10:12], 1)
	binary.LittleEndian.PutUint32(eocd[12:16], cdSize)
	binary.LittleEndian.PutUint32(eocd[16:20], cdOffset)
	if _, err := cw.Write(eocd[:]); err != nil {
		return cw.n, err
	}
	return cw.n, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func dosDateTime(t time.Time) (modTime, modDate uint16) {
	year := t.Year()
	if year < 1980 {
		return 0, (0 << 9) | (1 << 5) | 1
	}
	modTime = uint16((t.Hour() << 11) | (t.Minute() << 5) | (t.Second() / 2))
	modDate = uint16(((year - 1980) << 9) | (int(t.Month()) << 5) | t.Day())
	return modTime, modDate
}
