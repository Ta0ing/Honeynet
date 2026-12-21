package bgp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

const (
	HeaderLen     = 19
	MaxMessageLen = 4096
	BGPVersion    = 4
	ASTrans       = 23456

	MsgOpen         uint8 = 1
	MsgUpdate       uint8 = 2
	MsgNotification uint8 = 3
	MsgKeepalive    uint8 = 4

	OptParamCapability uint8 = 2
	CapMultiprotocol   uint8 = 1
	CapFourOctetASN    uint8 = 65

	AttrFlagOptional   uint8 = 0x80
	AttrFlagTransitive uint8 = 0x40

	AttrOrigin      uint8 = 1
	AttrASPath      uint8 = 2
	AttrNextHop     uint8 = 3
	AttrLocalPref   uint8 = 5
	AttrCommunities uint8 = 8

	OriginIGP        uint8 = 0
	ASSegmentSeq     uint8 = 2
	ErrHeader        uint8 = 1
	ErrOpen          uint8 = 2
	ErrUpdate        uint8 = 3
	ErrHoldTimerExp  uint8 = 4
	ErrFSM           uint8 = 5
	ErrCease         uint8 = 6
	SubBadPeerAS     uint8 = 2
	SubAdminShutdown uint8 = 2
	SubPeerDeconfig  uint8 = 3
)

var (
	ErrNonHostPrefix  = errors.New("bgp safety guardrail: only IPv4 /32 unicast host prefixes are permitted")
	ErrInvalidHeader  = errors.New("invalid BGP message header")
	ErrInvalidOpen    = errors.New("invalid BGP OPEN message")
	ErrInvalidUpdate  = errors.New("invalid BGP UPDATE message")
	ErrInvalidNextHop = errors.New("next-hop must be a valid IPv4 unicast address")
	bgpMarker         = bytes.Repeat([]byte{0xFF}, 16)
)

// ValidateHostRoutePrefix enforces the hard /32 host-route guardrail before any
// prefix can enter RIB-Out or be serialized onto the BGP wire.
func ValidateHostRoutePrefix(pfx netip.Prefix) error {
	if !pfx.IsValid() || !pfx.Addr().Is4() || pfx.Addr().Is4In6() || pfx.Bits() != 32 {
		return ErrNonHostPrefix
	}
	addr := pfx.Addr()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return ErrNonHostPrefix
	}
	return nil
}

// ParseCommunity parses standard RFC 1997 "ASN:Value" or well-known community strings.
func ParseCommunity(raw string) (uint32, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "no-export":
		return 0xFFFFFF01, nil
	case "no-advertise":
		return 0xFFFFFF02, nil
	case "no-export-subconfed":
		return 0xFFFFFF03, nil
	case "blackhole":
		return (65535 << 16) | 666, nil
	}
	hiStr, loStr, ok := strings.Cut(s, ":")
	if !ok {
		return 0, fmt.Errorf("community %q must use ASN:VALUE format (e.g. 65000:666)", raw)
	}
	hi, err1 := strconv.ParseUint(strings.TrimSpace(hiStr), 10, 16)
	lo, err2 := strconv.ParseUint(strings.TrimSpace(loStr), 10, 16)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("community %q out of 16-bit ASN:VALUE range", raw)
	}
	return (uint32(hi) << 16) | uint32(lo), nil
}

// FormatCommunity formats a 32-bit BGP community value as "ASN:VALUE".
func FormatCommunity(v uint32) string {
	return fmt.Sprintf("%d:%d", uint16(v>>16), uint16(v&0xFFFF))
}

func encodeFrame(msgType uint8, payload []byte) ([]byte, error) {
	total := HeaderLen + len(payload)
	if total > MaxMessageLen {
		return nil, fmt.Errorf("BGP message length %d exceeds %d", total, MaxMessageLen)
	}
	buf := make([]byte, total)
	copy(buf[:16], bgpMarker)
	binary.BigEndian.PutUint16(buf[16:18], uint16(total))
	buf[18] = msgType
	copy(buf[19:], payload)
	return buf, nil
}

// ReadMessage reads a single RFC 4271 framed message from r.
func ReadMessage(r io.Reader) (uint8, []byte, error) {
	var hdr [HeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if !bytes.Equal(hdr[:16], bgpMarker) {
		return 0, nil, ErrInvalidHeader
	}
	length := int(binary.BigEndian.Uint16(hdr[16:18]))
	if length < HeaderLen || length > MaxMessageLen {
		return 0, nil, ErrInvalidHeader
	}
	msgType := hdr[18]
	if length == HeaderLen {
		return msgType, nil, nil
	}
	payload := make([]byte, length-HeaderLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return msgType, payload, nil
}

// OpenMessage represents a BGP-4 OPEN PDU with RFC 6793 4-byte ASN support.
type OpenMessage struct {
	Version         uint8
	ASN             uint32
	HoldTime        uint16
	RouterID        netip.Addr
	HasFourOctetASN bool
}

func EncodeOpen(localASN uint32, holdTime uint16, routerID netip.Addr) ([]byte, error) {
	if !routerID.IsValid() || !routerID.Is4() {
		return nil, errors.New("router_id must be a valid IPv4 address")
	}
	headerAS := uint16(ASTrans)
	if localASN <= 65535 {
		headerAS = uint16(localASN)
	}
	// Capabilities: Multiprotocol IPv4 Unicast (code 1, len 4) + 4-Octet ASN (code 65, len 4)
	var caps [12]byte
	caps[0] = CapMultiprotocol
	caps[1] = 4
	binary.BigEndian.PutUint16(caps[2:4], 1) // AFI IPv4
	caps[4] = 0
	caps[5] = 1 // SAFI Unicast

	caps[6] = CapFourOctetASN
	caps[7] = 4
	binary.BigEndian.PutUint32(caps[8:12], localASN)

	optParams := make([]byte, 2+len(caps))
	optParams[0] = OptParamCapability
	optParams[1] = uint8(len(caps))
	copy(optParams[2:], caps[:])

	payload := make([]byte, 10+len(optParams))
	payload[0] = BGPVersion
	binary.BigEndian.PutUint16(payload[1:3], headerAS)
	binary.BigEndian.PutUint16(payload[3:5], holdTime)
	rid4 := routerID.As4()
	copy(payload[5:9], rid4[:])
	payload[9] = uint8(len(optParams))
	copy(payload[10:], optParams)
	return encodeFrame(MsgOpen, payload)
}

func DecodeOpen(payload []byte) (OpenMessage, error) {
	if len(payload) < 10 {
		return OpenMessage{}, ErrInvalidOpen
	}
	ver := payload[0]
	if ver != BGPVersion {
		return OpenMessage{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidOpen, ver)
	}
	headerAS := uint32(binary.BigEndian.Uint16(payload[1:3]))
	hold := binary.BigEndian.Uint16(payload[3:5])
	var rid4 [4]byte
	copy(rid4[:], payload[5:9])
	optLen := int(payload[9])
	if 10+optLen > len(payload) {
		return OpenMessage{}, ErrInvalidOpen
	}
	out := OpenMessage{
		Version:  ver,
		ASN:      headerAS,
		HoldTime: hold,
		RouterID: netip.AddrFrom4(rid4),
	}
	opts := payload[10 : 10+optLen]
	for len(opts) >= 2 {
		pType := opts[0]
		pLen := int(opts[1])
		opts = opts[2:]
		if pLen > len(opts) {
			return OpenMessage{}, ErrInvalidOpen
		}
		pVal := opts[:pLen]
		opts = opts[pLen:]
		if pType == OptParamCapability {
			for len(pVal) >= 2 {
				cCode := pVal[0]
				cLen := int(pVal[1])
				pVal = pVal[2:]
				if cLen > len(pVal) {
					return OpenMessage{}, ErrInvalidOpen
				}
				cVal := pVal[:cLen]
				pVal = pVal[cLen:]
				if cCode == CapFourOctetASN && cLen == 4 {
					out.ASN = binary.BigEndian.Uint32(cVal)
					out.HasFourOctetASN = true
				}
			}
		}
	}
	return out, nil
}

func EncodeKeepalive() []byte {
	frame, _ := encodeFrame(MsgKeepalive, nil)
	return frame
}

type NotificationMessage struct {
	ErrorCode    uint8
	ErrorSubcode uint8
	Data         []byte
}

func EncodeNotification(code, subcode uint8, data []byte) ([]byte, error) {
	payload := make([]byte, 2+len(data))
	payload[0] = code
	payload[1] = subcode
	copy(payload[2:], data)
	return encodeFrame(MsgNotification, payload)
}

func DecodeNotification(payload []byte) (NotificationMessage, error) {
	if len(payload) < 2 {
		return NotificationMessage{}, errors.New("short BGP NOTIFICATION")
	}
	return NotificationMessage{
		ErrorCode:    payload[0],
		ErrorSubcode: payload[1],
		Data:         append([]byte(nil), payload[2:]...),
	}, nil
}

// UpdateSpec specifies one BGP-4 UPDATE PDU containing /32 withdrawals and/or
// /32 announcements sharing identical path attributes.
type UpdateSpec struct {
	Withdrawn   []netip.Prefix
	Announced   []netip.Prefix
	NextHop     netip.Addr
	LocalASN    uint32
	IsIBGP      bool
	FourOctetAS bool
	LocalPref   uint32
	Communities []uint32
}

// EncodeUpdate serializes an RFC 4271 UPDATE message after enforcing the /32
// host-route invariant on every announced and withdrawn prefix.
func EncodeUpdate(spec UpdateSpec) ([]byte, error) {
	var withdrawnBuf bytes.Buffer
	for _, pfx := range spec.Withdrawn {
		if err := ValidateHostRoutePrefix(pfx); err != nil {
			return nil, err
		}
		a4 := pfx.Addr().As4()
		withdrawnBuf.WriteByte(32)
		withdrawnBuf.Write(a4[:])
	}

	var attrBuf bytes.Buffer
	var nlriBuf bytes.Buffer
	if len(spec.Announced) > 0 {
		if !spec.NextHop.IsValid() || !spec.NextHop.Is4() || spec.NextHop.IsUnspecified() {
			return nil, ErrInvalidNextHop
		}
		for _, pfx := range spec.Announced {
			if err := ValidateHostRoutePrefix(pfx); err != nil {
				return nil, err
			}
			a4 := pfx.Addr().As4()
			nlriBuf.WriteByte(32)
			nlriBuf.Write(a4[:])
		}

		// 1. ORIGIN = IGP (0)
		attrBuf.Write([]byte{AttrFlagTransitive, AttrOrigin, 1, OriginIGP})

		// 2. AS_PATH
		if spec.IsIBGP {
			attrBuf.Write([]byte{AttrFlagTransitive, AttrASPath, 0})
		} else if spec.FourOctetAS {
			attrBuf.Write([]byte{AttrFlagTransitive, AttrASPath, 6, ASSegmentSeq, 1})
			var asBytes [4]byte
			binary.BigEndian.PutUint32(asBytes[:], spec.LocalASN)
			attrBuf.Write(asBytes[:])
		} else {
			as2 := uint16(ASTrans)
			if spec.LocalASN <= 65535 {
				as2 = uint16(spec.LocalASN)
			}
			attrBuf.Write([]byte{AttrFlagTransitive, AttrASPath, 4, ASSegmentSeq, 1})
			var asBytes [2]byte
			binary.BigEndian.PutUint16(asBytes[:], as2)
			attrBuf.Write(asBytes[:])
		}

		// 3. NEXT_HOP
		nh4 := spec.NextHop.As4()
		attrBuf.Write([]byte{AttrFlagTransitive, AttrNextHop, 4})
		attrBuf.Write(nh4[:])

		// 4. LOCAL_PREF (well-known discretionary; RFC 4271 §5.1.5 — iBGP only)
		if spec.IsIBGP && spec.LocalPref > 0 {
			attrBuf.Write([]byte{AttrFlagTransitive, AttrLocalPref, 4})
			var lp [4]byte
			binary.BigEndian.PutUint32(lp[:], spec.LocalPref)
			attrBuf.Write(lp[:])
		}

		// 5. COMMUNITIES (RFC 1997 optional transitive)
		if len(spec.Communities) > 0 {
			cLen := len(spec.Communities) * 4
			if cLen > 255 {
				return nil, errors.New("too many BGP communities")
			}
			attrBuf.Write([]byte{AttrFlagOptional | AttrFlagTransitive, AttrCommunities, uint8(cLen)})
			for _, comm := range spec.Communities {
				var cb [4]byte
				binary.BigEndian.PutUint32(cb[:], comm)
				attrBuf.Write(cb[:])
			}
		}
	}

	payloadLen := 2 + withdrawnBuf.Len() + 2 + attrBuf.Len() + nlriBuf.Len()
	payload := make([]byte, 0, payloadLen)
	var len2 [2]byte
	binary.BigEndian.PutUint16(len2[:], uint16(withdrawnBuf.Len()))
	payload = append(payload, len2[:]...)
	payload = append(payload, withdrawnBuf.Bytes()...)
	binary.BigEndian.PutUint16(len2[:], uint16(attrBuf.Len()))
	payload = append(payload, len2[:]...)
	payload = append(payload, attrBuf.Bytes()...)
	payload = append(payload, nlriBuf.Bytes()...)
	return encodeFrame(MsgUpdate, payload)
}

type DecodedUpdate struct {
	Withdrawn   []netip.Prefix
	Announced   []netip.Prefix
	NextHop     netip.Addr
	ASPath      []uint32
	LocalPref   uint32
	Communities []uint32
}

func DecodeUpdate(payload []byte, fourOctetAS bool) (DecodedUpdate, error) {
	if len(payload) < 4 {
		return DecodedUpdate{}, ErrInvalidUpdate
	}
	wLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if 2+wLen+2 > len(payload) {
		return DecodedUpdate{}, ErrInvalidUpdate
	}
	var out DecodedUpdate
	withdrawn, err := decodeIPv4Prefixes(payload[2 : 2+wLen])
	if err != nil {
		return DecodedUpdate{}, err
	}
	out.Withdrawn = withdrawn

	pos := 2 + wLen
	aLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	if pos+aLen > len(payload) {
		return DecodedUpdate{}, ErrInvalidUpdate
	}
	attrs := payload[pos : pos+aLen]
	nlri := payload[pos+aLen:]

	for len(attrs) >= 2 {
		flags := attrs[0]
		code := attrs[1]
		attrs = attrs[2:]
		var valLen int
		if flags&0x10 != 0 {
			if len(attrs) < 2 {
				return DecodedUpdate{}, ErrInvalidUpdate
			}
			valLen = int(binary.BigEndian.Uint16(attrs[:2]))
			attrs = attrs[2:]
		} else {
			if len(attrs) < 1 {
				return DecodedUpdate{}, ErrInvalidUpdate
			}
			valLen = int(attrs[0])
			attrs = attrs[1:]
		}
		if valLen > len(attrs) {
			return DecodedUpdate{}, ErrInvalidUpdate
		}
		val := attrs[:valLen]
		attrs = attrs[valLen:]

		switch code {
		case AttrNextHop:
			if len(val) == 4 {
				var a4 [4]byte
				copy(a4[:], val)
				out.NextHop = netip.AddrFrom4(a4)
			}
		case AttrLocalPref:
			if len(val) == 4 {
				out.LocalPref = binary.BigEndian.Uint32(val)
			}
		case AttrCommunities:
			for i := 0; i+4 <= len(val); i += 4 {
				out.Communities = append(out.Communities, binary.BigEndian.Uint32(val[i:i+4]))
			}
		case AttrASPath:
			asWidth := 2
			if fourOctetAS {
				asWidth = 4
			}
			p := val
			for len(p) >= 2 {
				count := int(p[1])
				p = p[2:]
				if count*asWidth > len(p) {
					break
				}
				for i := 0; i < count; i++ {
					if asWidth == 4 {
						out.ASPath = append(out.ASPath, binary.BigEndian.Uint32(p[:4]))
					} else {
						out.ASPath = append(out.ASPath, uint32(binary.BigEndian.Uint16(p[:2])))
					}
					p = p[asWidth:]
				}
			}
		}
	}

	announced, err := decodeIPv4Prefixes(nlri)
	if err != nil {
		return DecodedUpdate{}, err
	}
	out.Announced = announced
	return out, nil
}

func decodeIPv4Prefixes(buf []byte) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for len(buf) > 0 {
		bits := int(buf[0])
		buf = buf[1:]
		octets := (bits + 7) / 8
		if bits > 32 || octets > len(buf) {
			return nil, ErrInvalidUpdate
		}
		var a4 [4]byte
		copy(a4[:], buf[:octets])
		buf = buf[octets:]
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(a4), bits))
	}
	return out, nil
}
