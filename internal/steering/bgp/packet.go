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

	AFIIPv4     uint16 = 1
	AFIIPv6     uint16 = 2
	SAFIUnicast uint8  = 1

	AttrFlagOptional    uint8 = 0x80
	AttrFlagTransitive  uint8 = 0x40
	AttrFlagExtendedLen uint8 = 0x10

	AttrOrigin        uint8 = 1
	AttrASPath        uint8 = 2
	AttrNextHop       uint8 = 3
	AttrLocalPref     uint8 = 5
	AttrCommunities   uint8 = 8
	AttrMPReachNLRI   uint8 = 14
	AttrMPUnreachNLRI uint8 = 15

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

	TCPMD5SigMaxKeyLen = 80
)

var (
	ErrNonHostPrefix  = errors.New("bgp safety guardrail: only single-host unicast prefixes (IPv4 /32 or IPv6 /128) are permitted")
	ErrInvalidHeader  = errors.New("invalid BGP message header")
	ErrInvalidOpen    = errors.New("invalid BGP OPEN message")
	ErrInvalidUpdate  = errors.New("invalid BGP UPDATE message")
	ErrInvalidNextHop = errors.New("next-hop must be a valid unicast address matching the route address family")
	ErrMD5KeyTooLong  = errors.New("bgp TCP_MD5SIG password exceeds 80-byte RFC 2385 kernel limit")
	bgpMarker         = bytes.Repeat([]byte{0xFF}, 16)

	ipv4ThisNetwork  = netip.MustParsePrefix("0.0.0.0/8")
	ipv4FutureClassE = netip.MustParsePrefix("240.0.0.0/4")
	ipv4Broadcast    = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// ValidateHostRoutePrefix enforces the hard single-host prefix guardrail
// (IPv4 /32 or IPv6 /128 unicast only) before any prefix can enter RIB-Out or
// be serialized onto the BGP wire. Any broader subnet prefix is rejected.
func ValidateHostRoutePrefix(pfx netip.Prefix) error {
	if !pfx.IsValid() {
		return ErrNonHostPrefix
	}
	addr := pfx.Addr()
	if addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return ErrNonHostPrefix
	}
	if addr.Is4() {
		if pfx.Bits() != 32 || addr == ipv4Broadcast || ipv4ThisNetwork.Contains(addr) || ipv4FutureClassE.Contains(addr) {
			return ErrNonHostPrefix
		}
		return nil
	}
	if addr.Is6() {
		if pfx.Bits() != 128 {
			return ErrNonHostPrefix
		}
		return nil
	}
	return ErrNonHostPrefix
}

// validateNextHopForFamily verifies that nh is a valid non-unspecified,
// non-multicast unicast address matching the address family (IPv4 vs IPv6).
func validateNextHopForFamily(nh netip.Addr, wantV4 bool) error {
	if !nh.IsValid() || nh.Zone() != "" || nh.Is4In6() || nh.IsUnspecified() || nh.IsMulticast() {
		return ErrInvalidNextHop
	}
	if wantV4 {
		if !nh.Is4() || nh == ipv4Broadcast {
			return ErrInvalidNextHop
		}
		return nil
	}
	if !nh.Is6() {
		return ErrInvalidNextHop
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

// OpenMessage represents a BGP-4 OPEN PDU with RFC 6793 4-byte ASN and
// RFC 4760 Multiprotocol (IPv4 / IPv6 Unicast) capability negotiation.
type OpenMessage struct {
	Version         uint8
	ASN             uint32
	HoldTime        uint16
	RouterID        netip.Addr
	HasFourOctetASN bool
	HasIPv4Unicast  bool
	HasIPv6Unicast  bool
}

func EncodeOpen(localASN uint32, holdTime uint16, routerID netip.Addr) ([]byte, error) {
	return EncodeOpenWithFamilies(localASN, holdTime, routerID, true, true)
}

// EncodeOpenWithFamilies encodes a BGP-4 OPEN PDU advertising the requested
// RFC 4760 Multiprotocol Unicast AFI/SAFI capabilities plus RFC 6793 4-byte ASN.
func EncodeOpenWithFamilies(localASN uint32, holdTime uint16, routerID netip.Addr, ipv4Unicast, ipv6Unicast bool) ([]byte, error) {
	if !routerID.IsValid() || !routerID.Is4() || routerID.Is4In6() {
		return nil, errors.New("router_id must be a valid IPv4 address")
	}
	headerAS := uint16(ASTrans)
	if localASN <= 65535 {
		headerAS = uint16(localASN)
	}
	var caps bytes.Buffer
	if ipv4Unicast {
		var mp4 [6]byte
		mp4[0] = CapMultiprotocol
		mp4[1] = 4
		binary.BigEndian.PutUint16(mp4[2:4], AFIIPv4)
		mp4[4] = 0
		mp4[5] = SAFIUnicast
		caps.Write(mp4[:])
	}
	if ipv6Unicast {
		var mp6 [6]byte
		mp6[0] = CapMultiprotocol
		mp6[1] = 4
		binary.BigEndian.PutUint16(mp6[2:4], AFIIPv6)
		mp6[4] = 0
		mp6[5] = SAFIUnicast
		caps.Write(mp6[:])
	}
	var as4 [6]byte
	as4[0] = CapFourOctetASN
	as4[1] = 4
	binary.BigEndian.PutUint32(as4[2:6], localASN)
	caps.Write(as4[:])

	optParams := make([]byte, 2+caps.Len())
	optParams[0] = OptParamCapability
	optParams[1] = uint8(caps.Len())
	copy(optParams[2:], caps.Bytes())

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
				switch {
				case cCode == CapFourOctetASN && cLen == 4:
					out.ASN = binary.BigEndian.Uint32(cVal)
					out.HasFourOctetASN = true
				case cCode == CapMultiprotocol && cLen == 4:
					afi := binary.BigEndian.Uint16(cVal[0:2])
					safi := cVal[3]
					if afi == AFIIPv4 && safi == SAFIUnicast {
						out.HasIPv4Unicast = true
					} else if afi == AFIIPv6 && safi == SAFIUnicast {
						out.HasIPv6Unicast = true
					}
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

// UpdateSpec specifies one BGP-4 / MP-BGP UPDATE PDU containing single-host
// (/32 IPv4 or /128 IPv6) withdrawals and/or announcements sharing identical
// path attributes.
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

func writePathAttr(dst *bytes.Buffer, flags, code uint8, val []byte) {
	if len(val) > 255 {
		dst.WriteByte(flags | AttrFlagExtendedLen)
		dst.WriteByte(code)
		var len2 [2]byte
		binary.BigEndian.PutUint16(len2[:], uint16(len(val)))
		dst.Write(len2[:])
	} else {
		dst.WriteByte(flags)
		dst.WriteByte(code)
		dst.WriteByte(uint8(len(val)))
	}
	dst.Write(val)
}

func writeCommonPathAttrs(attrBuf *bytes.Buffer, spec UpdateSpec) error {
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
	return nil
}

func writeDiscretionaryPathAttrs(attrBuf *bytes.Buffer, spec UpdateSpec) error {
	// LOCAL_PREF (well-known discretionary; RFC 4271 §5.1.5 — iBGP only)
	if spec.IsIBGP && spec.LocalPref > 0 {
		attrBuf.Write([]byte{AttrFlagTransitive, AttrLocalPref, 4})
		var lp [4]byte
		binary.BigEndian.PutUint32(lp[:], spec.LocalPref)
		attrBuf.Write(lp[:])
	}

	// COMMUNITIES (RFC 1997 optional transitive)
	if len(spec.Communities) > 0 {
		cLen := len(spec.Communities) * 4
		if cLen > 255 {
			return errors.New("too many BGP communities")
		}
		attrBuf.Write([]byte{AttrFlagOptional | AttrFlagTransitive, AttrCommunities, uint8(cLen)})
		for _, comm := range spec.Communities {
			var cb [4]byte
			binary.BigEndian.PutUint32(cb[:], comm)
			attrBuf.Write(cb[:])
		}
	}
	return nil
}

// EncodeUpdate serializes an RFC 4271 / RFC 4760 UPDATE message after enforcing
// the strict single-host (/32 IPv4, /128 IPv6) invariant on every prefix.
func EncodeUpdate(spec UpdateSpec) ([]byte, error) {
	var withdrawnBuf bytes.Buffer
	var v6Withdrawn []netip.Prefix
	for _, pfx := range spec.Withdrawn {
		if err := ValidateHostRoutePrefix(pfx); err != nil {
			return nil, err
		}
		if pfx.Addr().Is4() {
			a4 := pfx.Addr().As4()
			withdrawnBuf.WriteByte(32)
			withdrawnBuf.Write(a4[:])
		} else {
			v6Withdrawn = append(v6Withdrawn, pfx)
		}
	}

	var v4Announced, v6Announced []netip.Prefix
	for _, pfx := range spec.Announced {
		if err := ValidateHostRoutePrefix(pfx); err != nil {
			return nil, err
		}
		if pfx.Addr().Is4() {
			v4Announced = append(v4Announced, pfx)
		} else {
			v6Announced = append(v6Announced, pfx)
		}
	}
	if len(v4Announced) > 0 && len(v6Announced) > 0 {
		return nil, errors.New("cannot mix IPv4 /32 and IPv6 /128 announced routes in a single UPDATE NextHop")
	}

	var attrBuf bytes.Buffer
	var nlriBuf bytes.Buffer

	if len(v4Announced) > 0 {
		if err := validateNextHopForFamily(spec.NextHop, true); err != nil {
			return nil, err
		}
		for _, pfx := range v4Announced {
			a4 := pfx.Addr().As4()
			nlriBuf.WriteByte(32)
			nlriBuf.Write(a4[:])
		}
		if err := writeCommonPathAttrs(&attrBuf, spec); err != nil {
			return nil, err
		}
		// Traditional RFC 4271 IPv4 NEXT_HOP
		nh4 := spec.NextHop.As4()
		attrBuf.Write([]byte{AttrFlagTransitive, AttrNextHop, 4})
		attrBuf.Write(nh4[:])

		if err := writeDiscretionaryPathAttrs(&attrBuf, spec); err != nil {
			return nil, err
		}
	} else if len(v6Announced) > 0 {
		if err := validateNextHopForFamily(spec.NextHop, false); err != nil {
			return nil, err
		}
		if err := writeCommonPathAttrs(&attrBuf, spec); err != nil {
			return nil, err
		}
		if err := writeDiscretionaryPathAttrs(&attrBuf, spec); err != nil {
			return nil, err
		}
		// RFC 4760 §3 MP_REACH_NLRI (Attr 14, AFI=2 IPv6, SAFI=1 Unicast)
		var mpReach bytes.Buffer
		var afi2 [2]byte
		binary.BigEndian.PutUint16(afi2[:], AFIIPv6)
		mpReach.Write(afi2[:])
		mpReach.WriteByte(SAFIUnicast)
		nh16 := spec.NextHop.As16()
		mpReach.WriteByte(16) // Length of Next Hop Network Address
		mpReach.Write(nh16[:])
		mpReach.WriteByte(0) // Reserved
		for _, pfx := range v6Announced {
			a16 := pfx.Addr().As16()
			mpReach.WriteByte(128)
			mpReach.Write(a16[:])
		}
		writePathAttr(&attrBuf, AttrFlagOptional, AttrMPReachNLRI, mpReach.Bytes())
	}

	if len(v6Withdrawn) > 0 {
		// RFC 4760 §4 MP_UNREACH_NLRI (Attr 15, AFI=2 IPv6, SAFI=1 Unicast)
		var mpUnreach bytes.Buffer
		var afi2 [2]byte
		binary.BigEndian.PutUint16(afi2[:], AFIIPv6)
		mpUnreach.Write(afi2[:])
		mpUnreach.WriteByte(SAFIUnicast)
		for _, pfx := range v6Withdrawn {
			a16 := pfx.Addr().As16()
			mpUnreach.WriteByte(128)
			mpUnreach.Write(a16[:])
		}
		writePathAttr(&attrBuf, AttrFlagOptional, AttrMPUnreachNLRI, mpUnreach.Bytes())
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
		if flags&AttrFlagExtendedLen != 0 {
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
		case AttrMPReachNLRI:
			if len(val) < 5 {
				return DecodedUpdate{}, ErrInvalidUpdate
			}
			afi := binary.BigEndian.Uint16(val[0:2])
			safi := val[2]
			nhLen := int(val[3])
			if 4+nhLen+1 > len(val) {
				return DecodedUpdate{}, ErrInvalidUpdate
			}
			nhBytes := val[4 : 4+nhLen]
			mpNLRI := val[4+nhLen+1:]
			switch {
			case afi == AFIIPv6 && safi == SAFIUnicast:
				if nhLen != 16 && nhLen != 32 {
					return DecodedUpdate{}, ErrInvalidUpdate
				}
				var a16 [16]byte
				copy(a16[:], nhBytes[:16])
				out.NextHop = netip.AddrFrom16(a16)
				pfxs, pErr := decodeIPv6Prefixes(mpNLRI)
				if pErr != nil {
					return DecodedUpdate{}, pErr
				}
				out.Announced = append(out.Announced, pfxs...)
			case afi == AFIIPv4 && safi == SAFIUnicast:
				if nhLen != 4 {
					return DecodedUpdate{}, ErrInvalidUpdate
				}
				var a4 [4]byte
				copy(a4[:], nhBytes[:4])
				out.NextHop = netip.AddrFrom4(a4)
				pfxs, pErr := decodeIPv4Prefixes(mpNLRI)
				if pErr != nil {
					return DecodedUpdate{}, pErr
				}
				out.Announced = append(out.Announced, pfxs...)
			}
		case AttrMPUnreachNLRI:
			if len(val) < 3 {
				return DecodedUpdate{}, ErrInvalidUpdate
			}
			afi := binary.BigEndian.Uint16(val[0:2])
			safi := val[2]
			mpWithdrawn := val[3:]
			switch {
			case afi == AFIIPv6 && safi == SAFIUnicast:
				pfxs, pErr := decodeIPv6Prefixes(mpWithdrawn)
				if pErr != nil {
					return DecodedUpdate{}, pErr
				}
				out.Withdrawn = append(out.Withdrawn, pfxs...)
			case afi == AFIIPv4 && safi == SAFIUnicast:
				pfxs, pErr := decodeIPv4Prefixes(mpWithdrawn)
				if pErr != nil {
					return DecodedUpdate{}, pErr
				}
				out.Withdrawn = append(out.Withdrawn, pfxs...)
			}
		}
	}

	announced, err := decodeIPv4Prefixes(nlri)
	if err != nil {
		return DecodedUpdate{}, err
	}
	out.Announced = append(out.Announced, announced...)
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

func decodeIPv6Prefixes(buf []byte) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for len(buf) > 0 {
		bits := int(buf[0])
		buf = buf[1:]
		octets := (bits + 7) / 8
		if bits > 128 || octets > len(buf) {
			return nil, ErrInvalidUpdate
		}
		var a16 [16]byte
		copy(a16[:], buf[:octets])
		buf = buf[octets:]
		out = append(out, netip.PrefixFrom(netip.AddrFrom16(a16), bits))
	}
	return out, nil
}
