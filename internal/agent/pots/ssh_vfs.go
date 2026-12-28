package pots

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type sshDistroPersona struct {
	ID            string
	WelcomeBanner string
	OSRelease     string
	KernelRelease string
	KernelVersion string
	ProcVersion   string
}

type sshCPUProfile struct {
	cores int
	model string
	mhz   string
	cache string
}

type sshMemProfile struct {
	totalKB int
	freeKB  int
	availKB int
	bufKB   int
	cacheKB int
	swapKB  int
}

var (
	sshCPUProfiles = []sshCPUProfile{
		{cores: 2, model: "Intel(R) Xeon(R) Platinum 8260 CPU @ 2.40GHz", mhz: "2394.374", cache: "36608 KB"},
		{cores: 4, model: "Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz", mhz: "2992.968", cache: "36608 KB"},
		{cores: 4, model: "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", mhz: "2399.998", cache: "35840 KB"},
		{cores: 8, model: "AMD EPYC 7543 32-Core Processor", mhz: "2794.750", cache: "512 KB"},
		{cores: 2, model: "AMD EPYC 7R13 Processor", mhz: "2649.998", cache: "512 KB"},
	}
	sshMemProfiles = []sshMemProfile{
		{totalKB: 2021436, freeKB: 742116, availKB: 1284092, bufKB: 89412, cacheKB: 641220, swapKB: 1048572},
		{totalKB: 4018264, freeKB: 1584920, availKB: 2681440, bufKB: 142804, cacheKB: 1124080, swapKB: 2097148},
		{totalKB: 8149232, freeKB: 3294812, availKB: 5712408, bufKB: 236416, cacheKB: 2418912, swapKB: 2097148},
		{totalKB: 16378412, freeKB: 7812400, availKB: 12491020, bufKB: 412880, cacheKB: 4512904, swapKB: 4194300},
		{totalKB: 32841920, freeKB: 18412040, availKB: 26109840, bufKB: 684120, cacheKB: 7812400, swapKB: 4194300},
	}
	sshHostPrefixes = []string{"srv", "app", "web", "ops", "prod", "api", "worker", "node"}
)

func resolveSSHDistroPersona(sshBanner string) sshDistroPersona {
	return resolveSSHDistroPersonaForHost(sshBanner, "server", sshBanner)
}

func resolveSSHDistroPersonaForHost(sshBanner, host, seed string) sshDistroPersona {
	lower := strings.ToLower(sshBanner)
	lastLoginTime := time.Now().UTC().Add(-time.Duration(6+personaSeedUint64(seed, "ssh-lastlog")%240) * time.Hour)
	ipOctet3 := 1 + int(personaSeedUint64(seed, "ssh-ip3")%200)
	ipOctet4 := 2 + int(personaSeedUint64(seed, "ssh-ip4")%240)
	lastLoginLine := fmt.Sprintf("Last login: %s from 10.0.%d.%d", lastLoginTime.Format("Mon Jan _2 15:04:05 2006"), ipOctet3, ipOctet4)

	switch {
	case strings.Contains(lower, "debian"):
		return sshDistroPersona{
			ID:            "debian",
			WelcomeBanner: fmt.Sprintf("Linux %s 6.1.0-18-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01) x86_64", host),
			OSRelease:     "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nID=debian\nHOME_URL=\"https://www.debian.org/\"\n",
			KernelRelease: "6.1.0-18-amd64",
			KernelVersion: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)",
			ProcVersion:   "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)\n",
		}
	case strings.Contains(lower, "centos") || strings.Contains(lower, "el7"):
		return sshDistroPersona{
			ID:            "centos",
			WelcomeBanner: lastLoginLine,
			OSRelease:     "NAME=\"CentOS Linux\"\nVERSION=\"7 (Core)\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"7\"\nPRETTY_NAME=\"CentOS Linux 7 (Core)\"\n",
			KernelRelease: "3.10.0-1160.108.1.el7.x86_64",
			KernelVersion: "#1 SMP Thu Jan 25 16:17:31 UTC 2024",
			ProcVersion:   "Linux version 3.10.0-1160.108.1.el7.x86_64 (mockbuild@kbuilder.bsys.centos.org) (gcc version 4.8.5 20150623 (Red Hat 4.8.5-44) (GCC) ) #1 SMP Thu Jan 25 16:17:31 UTC 2024\n",
		}
	case strings.Contains(lower, "rocky") || strings.Contains(lower, "alma") || strings.Contains(lower, "el9") || strings.Contains(lower, "el8"):
		return sshDistroPersona{
			ID:            "rocky",
			WelcomeBanner: lastLoginLine,
			OSRelease:     "NAME=\"Rocky Linux\"\nVERSION=\"9.3 (Blue Onyx)\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.3\"\nPRETTY_NAME=\"Rocky Linux 9.3 (Blue Onyx)\"\n",
			KernelRelease: "5.14.0-362.18.1.el9_3.x86_64",
			KernelVersion: "#1 SMP PREEMPT_DYNAMIC Sun Feb 11 14:30:22 UTC 2024",
			ProcVersion:   "Linux version 5.14.0-362.18.1.el9_3.x86_64 (mockbuild@iad1-prod-build001.bld.equ.rockylinux.org) (gcc (GCC) 11.4.1 20230605 (Red Hat 11.4.1-2), GNU ld version 2.35.2-42.el9) #1 SMP PREEMPT_DYNAMIC Sun Feb 11 14:30:22 UTC 2024\n",
		}
	case strings.Contains(lower, "alpine"):
		return sshDistroPersona{
			ID:            "alpine",
			WelcomeBanner: "Welcome to Alpine!",
			OSRelease:     "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.19.1\nPRETTY_NAME=\"Alpine Linux v3.19\"\nHOME_URL=\"https://alpinelinux.org/\"\n",
			KernelRelease: "6.6.16-0-lts",
			KernelVersion: "#1-Alpine SMP PREEMPT_DYNAMIC 2024-02-09 13:55:59",
			ProcVersion:   "Linux version 6.6.16-0-lts (buildozer@build-3-19-x86_64) (gcc (Alpine 13.2.1_git20231014) 13.2.1 20231014) #1-Alpine SMP PREEMPT_DYNAMIC 2024-02-09 13:55:59\n",
		}
	default:
		return sshDistroPersona{
			ID:            "ubuntu",
			WelcomeBanner: "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n" + lastLoginLine,
			OSRelease:     "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.3 LTS (Jammy Jellyfish)\"\nID=ubuntu\nID_LIKE=debian\n",
			KernelRelease: "5.15.0-91-generic",
			KernelVersion: "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023",
			ProcVersion:   "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\n",
		}
	}
}

func newShellSandbox() *EphemeralSandbox {
	return NewEphemeralSandbox(SandboxOptions{
		MaxSources:          DefaultSandboxMaxSources,
		MaxEntriesPerSource: 128,
		MaxValueBytes:       16 << 10,
		TTL:                 DefaultSandboxTTL,
	})
}

const (
	vfsFilePrefix = "vfs:f:"
	vfsDirPrefix  = "vfs:d:"
	vfsTombPrefix = "vfs:t:"
)

type virtualShellSession struct {
	user     string
	host     string
	home     string
	cwd      string
	seed     string
	cpu      sshCPUProfile
	mem      sshMemProfile
	mac      string
	distro   sshDistroPersona
	sandbox  *EphemeralSandbox
	src, dst protocol.Endpoint
	env      map[string]string
	history  []string
	lastExit int
}

func newVirtualShellSession(user, host, sshBanner string, sandbox *EphemeralSandbox, src, dst protocol.Endpoint) *virtualShellSession {
	seed := fmt.Sprintf("ssh|%s|%s|%s:%d", host, sshBanner, dst.IP, dst.Port)
	return newVirtualShellSessionWithSeed(user, host, sshBanner, seed, sandbox, src, dst)
}

func newVirtualShellSessionWithSeed(user, host, sshBanner, seed string, sandbox *EphemeralSandbox, src, dst protocol.Endpoint) *virtualShellSession {
	user = sanitizeShellToken(user, "admin")
	host = sanitizeShellToken(host, "server")
	if seed == "" {
		seed = fmt.Sprintf("ssh|%s|%s|%s:%d", host, sshBanner, dst.IP, dst.Port)
	}
	home := "/home/" + user
	if user == "root" {
		home = "/root"
	}
	distro := resolveSSHDistroPersonaForHost(sshBanner, host, seed)
	if sandbox == nil || strings.TrimSpace(src.IP) == "" {
		sandbox = newShellSandbox()
	}
	cpu := sshCPUProfiles[int(personaSeedUint64(seed, "ssh-cpu")%uint64(len(sshCPUProfiles)))]
	mem := sshMemProfiles[int(personaSeedUint64(seed, "ssh-mem")%uint64(len(sshMemProfiles)))]
	macHex := personaSeedHex(seed, "ssh-mac", 3)
	mac := fmt.Sprintf("52:54:00:%s:%s:%s", macHex[0:2], macHex[2:4], macHex[4:6])
	s := &virtualShellSession{
		user:    user,
		host:    host,
		home:    home,
		cwd:     home,
		seed:    seed,
		cpu:     cpu,
		mem:     mem,
		mac:     mac,
		distro:  distro,
		sandbox: sandbox,
		src:     src,
		dst:     dst,
		env: map[string]string{
			"USER":     user,
			"LOGNAME":  user,
			"HOME":     home,
			"HOSTNAME": host,
			"SHELL":    "/bin/bash",
			"PATH":     "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"TERM":     "xterm-256color",
			"LANG":     "en_US.UTF-8",
		},
	}
	return s
}

func sanitizeShellToken(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < 32; i++ {
		ch := raw[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' {
			b.WriteByte(ch)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func (s *virtualShellSession) prompt() string {
	display := s.cwd
	if display == s.home {
		display = "~"
	} else if strings.HasPrefix(display, s.home+"/") {
		display = "~" + display[len(s.home):]
	}
	sigil := "$"
	if s.user == "root" {
		sigil = "#"
	}
	if s.distro.ID == "alpine" {
		return fmt.Sprintf("%s:%s%s ", s.host, display, sigil)
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.user, s.host, display, sigil)
}

func (s *virtualShellSession) resolvePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "~" {
		return s.home
	}
	if strings.HasPrefix(p, "~/") {
		p = s.home + p[1:]
	} else if !strings.HasPrefix(p, "/") {
		p = path.Join(s.cwd, p)
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func (s *virtualShellSession) baselineDirectories() map[string]bool {
	return map[string]bool{
		"/":                 true,
		"/bin":              true,
		"/boot":             true,
		"/dev":              true,
		"/etc":              true,
		"/etc/ssh":          true,
		"/home":             true,
		s.home:              true,
		s.home + "/backups": true,
		s.home + "/.ssh":    true,
		"/lib":              true,
		"/lib64":            true,
		"/mnt":              true,
		"/opt":              true,
		"/proc":             true,
		"/root":             true,
		"/run":              true,
		"/sbin":             true,
		"/srv":              true,
		"/sys":              true,
		"/tmp":              true,
		"/usr":              true,
		"/usr/bin":          true,
		"/usr/local":        true,
		"/usr/local/bin":    true,
		"/var":              true,
		"/var/log":          true,
		"/var/tmp":          true,
	}
}

func (s *virtualShellSession) baselineFiles() map[string]string {
	shellBin := "/bin/bash"
	var passwd string
	switch s.distro.ID {
	case "alpine":
		shellBin = "/bin/ash"
		passwd = "root:x:0:0:root:/root:/bin/ash\n" +
			"bin:x:1:1:bin:/bin:/sbin/nologin\n" +
			"daemon:x:2:2:daemon:/sbin:/sbin/nologin\n" +
			"nobody:x:65534:65534:nobody:/:/sbin/nologin\n"
	case "centos", "rocky":
		passwd = "root:x:0:0:root:/root:/bin/bash\n" +
			"bin:x:1:1:bin:/bin:/sbin/nologin\n" +
			"daemon:x:2:2:daemon:/sbin:/sbin/nologin\n" +
			"nobody:x:65534:65534:Kernel Overflow User:/:/sbin/nologin\n" +
			"systemd-network:x:192:192:systemd Network Management:/:/sbin/nologin\n" +
			"dbus:x:81:81:System message bus:/:/sbin/nologin\n"
	default:
		passwd = "root:x:0:0:root:/root:/bin/bash\n" +
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
			"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
			"sshd:x:106:65534::/run/sshd:/usr/sbin/nologin\n"
	}
	if s.user != "root" {
		passwd += fmt.Sprintf("%s:x:1000:1000:%s,,,:%s:%s\n", s.user, s.user, s.home, shellBin)
	} else {
		passwd += fmt.Sprintf("admin:x:1000:1000:admin,,,:/home/admin:%s\n", shellBin)
	}

	localIP := s.dst.IP
	if localIP == "" || localIP == "0.0.0.0" {
		localIP = "10.20.0.15"
	}

	upSec, centi := personaUptimeCenti(s.seed, "ssh-uptime", time.Now())
	cores := s.cpu.cores
	if cores <= 0 {
		cores = 2
	}
	vendor := "GenuineIntel"
	if strings.Contains(s.cpu.model, "AMD") {
		vendor = "AuthenticAMD"
	}
	var cpuInfo strings.Builder
	for i := 0; i < cores; i++ {
		if i > 0 {
			cpuInfo.WriteByte('\n')
		}
		fmt.Fprintf(&cpuInfo, "processor\t: %d\nvendor_id\t: %s\nmodel name\t: %s\ncpu MHz\t\t: %s\ncache size\t: %s\ncpu cores\t: %d\n",
			i, vendor, s.cpu.model, s.cpu.mhz, s.cpu.cache, cores)
	}
	idleSec := upSec*int64(cores)*9/10 + int64(centi)
	idleCenti := (centi*7 + int(personaSeedUint64(s.seed, "ssh-idle")%100)) % 100
	memInfo := fmt.Sprintf(
		"MemTotal:       %8d kB\nMemFree:        %8d kB\nMemAvailable:   %8d kB\nBuffers:        %8d kB\nCached:         %8d kB\n",
		s.mem.totalKB, s.mem.freeKB, s.mem.availKB, s.mem.bufKB, s.mem.cacheKB,
	)

	return map[string]string{
		"/etc/os-release":          s.distro.OSRelease,
		"/etc/passwd":              passwd,
		"/etc/hostname":            s.host + "\n",
		"/etc/hosts":               fmt.Sprintf("127.0.0.1\tlocalhost\n%s\t%s\n", localIP, s.host),
		"/etc/issue":               s.distro.WelcomeBanner + "\n",
		"/proc/version":            s.distro.ProcVersion,
		"/proc/uptime":             fmt.Sprintf("%d.%02d %d.%02d\n", upSec, centi, idleSec, idleCenti),
		"/proc/cpuinfo":            cpuInfo.String(),
		"/proc/meminfo":            memInfo,
		s.home + "/.bash_logout":   "# ~/.bash_logout: executed by bash(1) when login shell exits.\n",
		s.home + "/.bashrc":        "# ~/.bashrc: executed by bash(1) for non-login shells.\nexport PS1='\\u@\\h:\\w\\$ '\n",
		s.home + "/.profile":       "# ~/.profile: executed by the command interpreter for login shells.\n",
	}
}

func (s *virtualShellSession) isTombstoned(absPath string) bool {
	if s.sandbox == nil {
		return false
	}
	_, ok := s.sandbox.Get(s.src.IP, vfsTombPrefix+absPath)
	return ok
}

func (s *virtualShellSession) isDir(absPath string) bool {
	absPath = path.Clean(absPath)
	if absPath == "/" {
		return true
	}
	if s.sandbox != nil {
		if _, ok := s.sandbox.Get(s.src.IP, vfsDirPrefix+absPath); ok {
			return true
		}
		if s.isTombstoned(absPath) {
			return false
		}
	}
	return s.baselineDirectories()[absPath]
}

func (s *virtualShellSession) readFile(absPath string) (string, bool) {
	absPath = path.Clean(absPath)
	if s.sandbox != nil {
		if val, ok := s.sandbox.Get(s.src.IP, vfsFilePrefix+absPath); ok {
			return val, true
		}
		if s.isTombstoned(absPath) {
			return "", false
		}
	}
	val, ok := s.baselineFiles()[absPath]
	return val, ok
}

func (s *virtualShellSession) writeFile(absPath, content string, appendMode bool) error {
	absPath = path.Clean(absPath)
	if absPath == "/" || s.isDir(absPath) {
		return fmt.Errorf("Is a directory")
	}
	parent := path.Dir(absPath)
	if !s.isDir(parent) {
		return fmt.Errorf("No such file or directory")
	}
	if s.sandbox == nil {
		return nil
	}
	if appendMode {
		if prev, ok := s.readFile(absPath); ok {
			content = prev + content
		}
	}
	s.sandbox.Del(s.src.IP, vfsTombPrefix+absPath)
	s.sandbox.Set(s.src.IP, vfsFilePrefix+absPath, content, 0)
	return nil
}

func (s *virtualShellSession) makeDir(absPath string, parents bool) error {
	absPath = path.Clean(absPath)
	if absPath == "/" {
		return nil
	}
	if _, isFile := s.readFile(absPath); isFile {
		return fmt.Errorf("File exists")
	}
	if s.isDir(absPath) {
		if parents {
			return nil
		}
		return fmt.Errorf("File exists")
	}
	parent := path.Dir(absPath)
	if !s.isDir(parent) {
		if !parents {
			return fmt.Errorf("No such file or directory")
		}
		if err := s.makeDir(parent, true); err != nil {
			return err
		}
	}
	if s.sandbox != nil {
		s.sandbox.Del(s.src.IP, vfsTombPrefix+absPath)
		s.sandbox.Set(s.src.IP, vfsDirPrefix+absPath, "1", 0)
	}
	return nil
}

func (s *virtualShellSession) removePath(absPath string, recursive, force bool) error {
	absPath = path.Clean(absPath)
	if absPath == "/" {
		return fmt.Errorf("cannot remove '/'")
	}
	if _, isFile := s.readFile(absPath); isFile {
		if s.sandbox != nil {
			s.sandbox.Del(s.src.IP, vfsFilePrefix+absPath)
			if _, base := s.baselineFiles()[absPath]; base {
				s.sandbox.Set(s.src.IP, vfsTombPrefix+absPath, "1", 0)
			}
		}
		return nil
	}
	if s.isDir(absPath) {
		if !recursive {
			return fmt.Errorf("Is a directory")
		}
		if s.sandbox != nil {
			prefixF := vfsFilePrefix + absPath + "/"
			prefixD := vfsDirPrefix + absPath + "/"
			for _, k := range s.sandbox.Keys(s.src.IP, "*") {
				if strings.HasPrefix(k, prefixF) || strings.HasPrefix(k, prefixD) {
					s.sandbox.Del(s.src.IP, k)
				}
			}
			s.sandbox.Del(s.src.IP, vfsDirPrefix+absPath)
			if s.baselineDirectories()[absPath] {
				s.sandbox.Set(s.src.IP, vfsTombPrefix+absPath, "1", 0)
			}
			for baseFile := range s.baselineFiles() {
				if strings.HasPrefix(baseFile, absPath+"/") {
					s.sandbox.Set(s.src.IP, vfsTombPrefix+baseFile, "1", 0)
				}
			}
		}
		return nil
	}
	if force {
		return nil
	}
	return fmt.Errorf("No such file or directory")
}

type vfsDirEntry struct {
	Name  string
	IsDir bool
	Size  int
}

func (s *virtualShellSession) listDir(absDir string) ([]vfsDirEntry, bool) {
	absDir = path.Clean(absDir)
	if !s.isDir(absDir) {
		return nil, false
	}
	entries := make(map[string]vfsDirEntry)
	addChild := func(fullPath string, isDir bool, size int) {
		if fullPath == absDir || path.Dir(fullPath) != absDir {
			return
		}
		name := path.Base(fullPath)
		if name == "" || name == "/" || name == "." {
			return
		}
		entries[name] = vfsDirEntry{Name: name, IsDir: isDir, Size: size}
	}

	for d := range s.baselineDirectories() {
		if !s.isTombstoned(d) {
			addChild(d, true, 4096)
		}
	}
	for f, content := range s.baselineFiles() {
		if !s.isTombstoned(f) {
			addChild(f, false, len(content))
		}
	}
	if s.sandbox != nil {
		for _, k := range s.sandbox.Keys(s.src.IP, "*") {
			switch {
			case strings.HasPrefix(k, vfsDirPrefix):
				d := strings.TrimPrefix(k, vfsDirPrefix)
				if !s.isTombstoned(d) {
					addChild(d, true, 4096)
				}
			case strings.HasPrefix(k, vfsFilePrefix):
				f := strings.TrimPrefix(k, vfsFilePrefix)
				if !s.isTombstoned(f) {
					val, _ := s.sandbox.Get(s.src.IP, k)
					addChild(f, false, len(val))
				}
			}
		}
	}

	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]vfsDirEntry, 0, len(names))
	for _, name := range names {
		out = append(out, entries[name])
	}
	return out, true
}

func toCRLF(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return strings.ReplaceAll(text, "\n", "\r\n")
}

// ExecuteLine executes one shell command line (supporting `;`, `&&`, `||`, basic `|`,
// and `>` / `>>` redirections) inside the per-attacker CoW virtual filesystem.
// Returns formatted CRLF output, exit code, and whether `exit`/`logout` was invoked.
func (s *virtualShellSession) ExecuteLine(line string) (output string, exitCode int, shouldExit bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", 0, false
	}
	if len(s.history) < 64 {
		s.history = append(s.history, trimmed)
	}

	segments := splitShellChain(trimmed)
	var out strings.Builder
	code := 0
	for i, seg := range segments {
		if i > 0 {
			switch seg.prevOp {
			case "&&":
				if code != 0 {
					continue
				}
			case "||":
				if code == 0 {
					continue
				}
			}
		}
		segOut, segCode, exitNow := s.executePipeline(seg.cmd)
		out.WriteString(segOut)
		code = segCode
		s.lastExit = code
		if exitNow {
			return toCRLF(out.String()), code, true
		}
	}
	return toCRLF(out.String()), code, false
}

type shellChainSegment struct {
	prevOp string
	cmd    string
}

func splitShellChain(line string) []shellChainSegment {
	var out []shellChainSegment
	inSingle, inDouble, escaped := false, false, false
	start := 0
	prevOp := ""
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if ch == ';' {
			if part := strings.TrimSpace(line[start:i]); part != "" {
				out = append(out, shellChainSegment{prevOp: prevOp, cmd: part})
			}
			prevOp = ";"
			start = i + 1
		} else if i+1 < len(line) && ((ch == '&' && line[i+1] == '&') || (ch == '|' && line[i+1] == '|')) {
			op := line[i : i+2]
			if part := strings.TrimSpace(line[start:i]); part != "" {
				out = append(out, shellChainSegment{prevOp: prevOp, cmd: part})
			}
			prevOp = op
			i++
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(line[start:]); tail != "" {
		out = append(out, shellChainSegment{prevOp: prevOp, cmd: tail})
	}
	return out
}

func splitShellPipes(cmd string) []string {
	var out []string
	inSingle, inDouble, escaped := false, false, false
	start := 0
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && ch == '|' {
			out = append(out, strings.TrimSpace(cmd[start:i]))
			start = i + 1
		}
	}
	out = append(out, strings.TrimSpace(cmd[start:]))
	return out
}

func (s *virtualShellSession) executePipeline(cmd string) (string, int, bool) {
	stages := splitShellPipes(cmd)
	var stdin string
	var code int
	for i, stage := range stages {
		if stage == "" {
			continue
		}
		out, c, exitNow := s.executeRedirectedStage(stage, stdin, i > 0)
		if exitNow {
			return out, c, true
		}
		stdin = out
		code = c
	}
	return stdin, code, false
}

func (s *virtualShellSession) executeRedirectedStage(stage, stdin string, hasStdin bool) (string, int, bool) {
	args, redirTarget, appendMode := s.tokenizeWithRedirection(stage)
	if len(args) == 0 {
		return "", 0, false
	}
	out, code, exitNow := s.execCommand(args, stdin, hasStdin)
	if exitNow || redirTarget == "" {
		return out, code, exitNow
	}
	absTarget := s.resolvePath(redirTarget)
	if absTarget == "/dev/null" {
		return "", code, false
	}
	if err := s.writeFile(absTarget, out, appendMode); err != nil {
		return fmt.Sprintf("-bash: %s: %s\n", redirTarget, err.Error()), 1, false
	}
	return "", code, false
}

func (s *virtualShellSession) expandVars(token string) string {
	if !strings.Contains(token, "$") {
		return token
	}
	var b strings.Builder
	for i := 0; i < len(token); i++ {
		if token[i] != '$' || i+1 >= len(token) {
			b.WriteByte(token[i])
			continue
		}
		if token[i+1] == '?' {
			b.WriteString(strconv.Itoa(s.lastExit))
			i++
			continue
		}
		j := i + 1
		if token[j] == '{' {
			end := strings.IndexByte(token[j+1:], '}')
			if end >= 0 {
				name := token[j+1 : j+1+end]
				b.WriteString(s.lookupVar(name))
				i = j + 1 + end
				continue
			}
		}
		for j < len(token) && ((token[j] >= 'A' && token[j] <= 'Z') || (token[j] >= 'a' && token[j] <= 'z') || (token[j] >= '0' && token[j] <= '9') || token[j] == '_') {
			j++
		}
		if j == i+1 {
			b.WriteByte('$')
			continue
		}
		b.WriteString(s.lookupVar(token[i+1 : j]))
		i = j - 1
	}
	return b.String()
}

func (s *virtualShellSession) lookupVar(name string) string {
	switch name {
	case "PWD":
		return s.cwd
	case "UID":
		if s.user == "root" {
			return "0"
		}
		return "1000"
	default:
		return s.env[name]
	}
}

func (s *virtualShellSession) tokenizeWithRedirection(stage string) ([]string, string, bool) {
	var tokens []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	hadQuote := false
	expandCurrent := true

	flush := func() {
		if cur.Len() > 0 || hadQuote {
			tok := cur.String()
			if expandCurrent {
				tok = s.expandVars(tok)
			}
			tokens = append(tokens, tok)
			cur.Reset()
			hadQuote = false
			expandCurrent = true
		}
	}

	var redirTarget string
	var appendMode bool
	awaitRedir := false

	pushOrRedir := func(tok string) {
		if awaitRedir {
			redirTarget = tok
			awaitRedir = false
		} else {
			tokens = append(tokens, tok)
		}
	}

	rawTokens := make([]string, 0, 8)
	isRedirOp := make([]bool, 0, 8)

	for i := 0; i < len(stage); i++ {
		ch := stage[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			hadQuote = true
			if inSingle {
				expandCurrent = false
			}
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			hadQuote = true
			continue
		}
		if !inSingle && !inDouble {
			if ch == ' ' || ch == '\t' {
				if cur.Len() > 0 || hadQuote {
					tok := cur.String()
					if expandCurrent {
						tok = s.expandVars(tok)
					}
					rawTokens = append(rawTokens, tok)
					isRedirOp = append(isRedirOp, false)
					cur.Reset()
					hadQuote = false
					expandCurrent = true
				}
				continue
			}
			if ch == '>' {
				// Optional leading fd like "2>" or "1>"
				if (cur.String() == "1" || cur.String() == "2") && !hadQuote {
					cur.Reset()
				} else if cur.Len() > 0 || hadQuote {
					tok := cur.String()
					if expandCurrent {
						tok = s.expandVars(tok)
					}
					rawTokens = append(rawTokens, tok)
					isRedirOp = append(isRedirOp, false)
					cur.Reset()
					hadQuote = false
					expandCurrent = true
				}
				op := ">"
				if i+1 < len(stage) && stage[i+1] == '>' {
					op = ">>"
					i++
				}
				rawTokens = append(rawTokens, op)
				isRedirOp = append(isRedirOp, true)
				continue
			}
		}
		cur.WriteByte(ch)
	}
	_ = flush
	if cur.Len() > 0 || hadQuote {
		tok := cur.String()
		if expandCurrent {
			tok = s.expandVars(tok)
		}
		rawTokens = append(rawTokens, tok)
		isRedirOp = append(isRedirOp, false)
	}

	for idx, tok := range rawTokens {
		if isRedirOp[idx] {
			appendMode = tok == ">>"
			awaitRedir = true
			continue
		}
		pushOrRedir(tok)
	}
	return tokens, redirTarget, appendMode
}

func (s *virtualShellSession) execCommand(args []string, stdin string, hasStdin bool) (string, int, bool) {
	// Handle inline VAR=val assignments.
	for len(args) > 0 && strings.Contains(args[0], "=") && !strings.HasPrefix(args[0], "=") && !strings.Contains(args[0], "/") {
		k, v, _ := strings.Cut(args[0], "=")
		if k != "" && sanitizeShellToken(k, "") == k {
			s.env[k] = v
			args = args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		return "", 0, false
	}

	cmd := args[0]
	// Normalize "/bin/ls" -> "ls" if invoked via standard bin path.
	if strings.HasPrefix(cmd, "/bin/") || strings.HasPrefix(cmd, "/usr/bin/") || strings.HasPrefix(cmd, "/sbin/") || strings.HasPrefix(cmd, "/usr/sbin/") {
		cmd = path.Base(cmd)
	}

	switch cmd {
	case "exit", "logout":
		return "logout\n", 0, true

	case "true", ":":
		return "", 0, false

	case "false":
		return "", 1, false

	case "pwd":
		return s.cwd + "\n", 0, false

	case "whoami":
		return s.user + "\n", 0, false

	case "id":
		if s.user == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\n", 0, false
		}
		if s.distro.ID == "centos" || s.distro.ID == "rocky" || s.distro.ID == "alpine" {
			return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),10(wheel)\n", s.user, s.user, s.user), 0, false
		}
		return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),27(sudo)\n", s.user, s.user, s.user), 0, false

	case "hostname":
		return s.host + "\n", 0, false

	case "cd":
		dest := s.home
		if len(args) > 1 {
			if args[1] == "-" {
				dest = s.cwd
			} else {
				dest = s.resolvePath(args[1])
			}
		}
		if _, isFile := s.readFile(dest); isFile {
			return fmt.Sprintf("-bash: cd: %s: Not a directory\n", args[1]), 1, false
		}
		if !s.isDir(dest) {
			return fmt.Sprintf("-bash: cd: %s: No such file or directory\n", args[1]), 1, false
		}
		s.cwd = dest
		s.env["PWD"] = dest
		return "", 0, false

	case "ls", "dir":
		return s.cmdLS(args[1:])

	case "cat":
		if len(args) == 1 {
			if hasStdin {
				return stdin, 0, false
			}
			return "", 0, false
		}
		var out strings.Builder
		code := 0
		for _, target := range args[1:] {
			if strings.HasPrefix(target, "-") {
				continue
			}
			abs := s.resolvePath(target)
			if s.isDir(abs) {
				fmt.Fprintf(&out, "cat: %s: Is a directory\n", target)
				code = 1
				continue
			}
			content, ok := s.readFile(abs)
			if !ok {
				fmt.Fprintf(&out, "cat: %s: No such file or directory\n", target)
				code = 1
				continue
			}
			out.WriteString(content)
		}
		return out.String(), code, false

	case "uname":
		return s.cmdUname(args[1:]), 0, false

	case "echo":
		noNewline := false
		rest := args[1:]
		for len(rest) > 0 && (rest[0] == "-n" || rest[0] == "-e") {
			if rest[0] == "-n" {
				noNewline = true
			}
			rest = rest[1:]
		}
		out := strings.Join(rest, " ")
		if !noNewline {
			out += "\n"
		}
		return out, 0, false

	case "mkdir":
		parents := false
		var targets []string
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				if strings.Contains(a, "p") {
					parents = true
				}
				continue
			}
			targets = append(targets, a)
		}
		if len(targets) == 0 {
			return "mkdir: missing operand\n", 1, false
		}
		var out strings.Builder
		code := 0
		for _, t := range targets {
			if err := s.makeDir(s.resolvePath(t), parents); err != nil {
				fmt.Fprintf(&out, "mkdir: cannot create directory '%s': %s\n", t, err.Error())
				code = 1
			}
		}
		return out.String(), code, false

	case "touch":
		var targets []string
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") {
				targets = append(targets, a)
			}
		}
		if len(targets) == 0 {
			return "touch: missing file operand\n", 1, false
		}
		var out strings.Builder
		code := 0
		for _, t := range targets {
			abs := s.resolvePath(t)
			if s.isDir(abs) {
				continue
			}
			if _, exists := s.readFile(abs); exists {
				continue
			}
			if err := s.writeFile(abs, "", false); err != nil {
				fmt.Fprintf(&out, "touch: cannot touch '%s': %s\n", t, err.Error())
				code = 1
			}
		}
		return out.String(), code, false

	case "rm":
		recursive, force := false, false
		var targets []string
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				if strings.ContainsAny(a, "rR") {
					recursive = true
				}
				if strings.Contains(a, "f") {
					force = true
				}
				continue
			}
			targets = append(targets, a)
		}
		if len(targets) == 0 {
			if force {
				return "", 0, false
			}
			return "rm: missing operand\n", 1, false
		}
		var out strings.Builder
		code := 0
		for _, t := range targets {
			if err := s.removePath(s.resolvePath(t), recursive, force); err != nil {
				fmt.Fprintf(&out, "rm: cannot remove '%s': %s\n", t, err.Error())
				code = 1
			}
		}
		return out.String(), code, false

	case "cp", "mv":
		var paths []string
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") {
				paths = append(paths, a)
			}
		}
		if len(paths) < 2 {
			return cmd + ": missing destination file operand\n", 1, false
		}
		srcAbs := s.resolvePath(paths[0])
		dstAbs := s.resolvePath(paths[1])
		content, ok := s.readFile(srcAbs)
		if !ok {
			return fmt.Sprintf("%s: cannot stat '%s': No such file or directory\n", cmd, paths[0]), 1, false
		}
		if s.isDir(dstAbs) {
			dstAbs = path.Join(dstAbs, path.Base(srcAbs))
		}
		if err := s.writeFile(dstAbs, content, false); err != nil {
			return fmt.Sprintf("%s: cannot create regular file '%s': %s\n", cmd, paths[1], err.Error()), 1, false
		}
		if cmd == "mv" {
			_ = s.removePath(srcAbs, false, true)
		}
		return "", 0, false

	case "chmod", "chown":
		if len(args) < 3 {
			return fmt.Sprintf("%s: missing operand\n", cmd), 1, false
		}
		var out strings.Builder
		code := 0
		for _, p := range args[2:] {
			if strings.HasPrefix(p, "-") {
				continue
			}
			abs := s.resolvePath(p)
			if _, isFile := s.readFile(abs); !isFile && !s.isDir(abs) {
				fmt.Fprintf(&out, "%s: cannot access '%s': No such file or directory\n", cmd, p)
				code = 1
			}
		}
		return out.String(), code, false

	case "env", "printenv":
		keys := make([]string, 0, len(s.env)+1)
		for k := range s.env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&out, "%s=%s\n", k, s.env[k])
		}
		fmt.Fprintf(&out, "PWD=%s\n", s.cwd)
		return out.String(), 0, false

	case "export":
		for _, a := range args[1:] {
			if k, v, ok := strings.Cut(a, "="); ok && sanitizeShellToken(k, "") == k {
				s.env[k] = v
			}
		}
		return "", 0, false

	case "ps":
		showFull := false
		for _, a := range args[1:] {
			if strings.ContainsAny(a, "auxef") {
				showFull = true
			}
		}
		initProc := "systemd"
		shellName := "-bash"
		remoteProc := "sshd"
		if s.distro.ID == "alpine" {
			initProc = "init"
			shellName = "-ash"
		}
		if strings.HasPrefix(s.seed, "telnet|") {
			remoteProc = "in.telnetd"
		}
		if showFull {
			return fmt.Sprintf("USER       PID %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.2 169420 11284 ?        Ss   00:00   0:04 /sbin/%s\nroot       412  0.0  0.1 224160  5612 ?        Ssl  00:00   0:01 /usr/sbin/rsyslogd -n\nroot       518  0.0  0.0   6816  2840 ?        Ss   00:00   0:00 /usr/sbin/cron -f\nroot       624  0.0  0.1  15428  9104 ?        Ss   00:00   0:02 %s\n%-8s  2184  0.0  0.1  15840  6420 pts/0    Ss   12:00   0:00 %s\n%-8s  2240  0.0  0.0   9840  3412 pts/0    R+   12:00   0:00 ps %s\n", initProc, remoteProc, s.user, shellName, s.user, strings.Join(args[1:], " ")), 0, false
		}
		return fmt.Sprintf("    PID TTY          TIME CMD\n      1 ?        00:00:04 %s\n    412 ?        00:00:01 rsyslogd\n    518 ?        00:00:00 cron\n    624 ?        00:00:02 %s\n   2191 pts/0    00:00:00 %s\n   2240 pts/0    00:00:00 ps\n", initProc, remoteProc, shellName), 0, false

	case "ss", "netstat":
		localIP := s.dst.IP
		if localIP == "" {
			localIP = "0.0.0.0"
		}
		port := s.dst.Port
		if port == 0 {
			port = 22
		}
		if cmd == "netstat" {
			return fmt.Sprintf("Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State\ntcp        0      0 0.0.0.0:%-5d           0.0.0.0:*               LISTEN\ntcp        0      0 %s:%-5d      %s:%-5d     ESTABLISHED\n", port, localIP, port, s.src.IP, s.src.Port), 0, false
		}
		return fmt.Sprintf("Netid  State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port\ntcp    LISTEN  0       128      0.0.0.0:%d           0.0.0.0:*\ntcp    ESTAB   0       0        %s:%d       %s:%d\n", port, localIP, port, s.src.IP, s.src.Port), 0, false

	case "ip", "ifconfig":
		localIP := s.dst.IP
		if localIP == "" || localIP == "0.0.0.0" || localIP == "127.0.0.1" {
			localIP = fmt.Sprintf("10.%d.%d.%d", 10+int(personaSeedUint64(s.seed, "ip-o2")%200), 1+int(personaSeedUint64(s.seed, "ip-o3")%200), 15+int(personaSeedUint64(s.seed, "ip-o4")%200))
		}
		brd := "10.20.0.255"
		gw := "10.20.0.1"
		prefix := "10.20.0.0/24"
		if octets := strings.Split(localIP, "."); len(octets) == 4 {
			brd = octets[0] + "." + octets[1] + "." + octets[2] + ".255"
			gw = octets[0] + "." + octets[1] + "." + octets[2] + ".1"
			prefix = octets[0] + "." + octets[1] + "." + octets[2] + ".0/24"
		}
		if cmd == "ip" && len(args) > 1 && strings.HasPrefix(args[1], "r") {
			return fmt.Sprintf("default via %s dev eth0 proto static\n%s dev eth0 proto kernel scope link src %s\n", gw, prefix, localIP), 0, false
		}
		if cmd == "ifconfig" {
			return fmt.Sprintf("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet %s  netmask 255.255.255.0  broadcast %s\n        ether %s  txqueuelen 1000  (Ethernet)\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n", localIP, brd, s.mac), 0, false
		}
		return fmt.Sprintf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 brd %s scope global eth0\n", s.mac, localIP, brd), 0, false

	case "grep":
		return s.cmdGrep(args[1:], stdin, hasStdin)

	case "head", "tail":
		content := stdin
		if len(args) > 1 && !strings.HasPrefix(args[len(args)-1], "-") {
			if c, ok := s.readFile(s.resolvePath(args[len(args)-1])); ok {
				content = c
			} else {
				return fmt.Sprintf("%s: cannot open '%s' for reading: No such file or directory\n", cmd, args[len(args)-1]), 1, false
			}
		}
		lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
		if len(lines) > 10 {
			if cmd == "head" {
				lines = lines[:10]
			} else {
				lines = lines[len(lines)-10:]
			}
		}
		if content == "" {
			return "", 0, false
		}
		return strings.Join(lines, "\n") + "\n", 0, false

	case "wc":
		content := stdin
		if len(args) > 1 && !strings.HasPrefix(args[len(args)-1], "-") {
			if c, ok := s.readFile(s.resolvePath(args[len(args)-1])); ok {
				content = c
			}
		}
		lines := strings.Count(content, "\n")
		words := len(strings.Fields(content))
		return fmt.Sprintf("%d %d %d\n", lines, words, len(content)), 0, false

	case "which":
		if len(args) < 2 {
			return "", 1, false
		}
		known := map[string]string{
			"bash": "/bin/bash", "sh": "/bin/sh", "ash": "/bin/ash", "ls": "/bin/ls", "cat": "/bin/cat",
			"grep": "/bin/grep", "sed": "/bin/sed", "awk": "/usr/bin/awk", "find": "/usr/bin/find",
			"python3": "/usr/bin/python3", "perl": "/usr/bin/perl", "curl": "/usr/bin/curl", "wget": "/usr/bin/wget",
			"ssh": "/usr/bin/ssh", "scp": "/usr/bin/scp", "sftp": "/usr/bin/sftp", "ip": "/sbin/ip", "ss": "/bin/ss",
			"netstat": "/bin/netstat", "ps": "/bin/ps", "top": "/usr/bin/top", "df": "/bin/df", "free": "/usr/bin/free",
			"id": "/usr/bin/id", "whoami": "/usr/bin/whoami", "uname": "/bin/uname", "tar": "/bin/tar", "gzip": "/bin/gzip",
			"mkdir": "/bin/mkdir", "rm": "/bin/rm", "cp": "/bin/cp", "mv": "/bin/mv", "chmod": "/bin/chmod",
			"chown": "/bin/chown", "head": "/usr/bin/head", "tail": "/usr/bin/tail", "wc": "/usr/bin/wc",
		}
		if p, ok := known[args[1]]; ok {
			return p + "\n", 0, false
		}
		return "", 1, false

	case "uptime":
		now := time.Now().UTC()
		upSec := personaUptimeSeconds(s.seed, "ssh-uptime", now)
		days := upSec / 86400
		rem := upSec % 86400
		hours := rem / 3600
		mins := (rem % 3600) / 60
		l1 := float64(2+personaSeedUint64(s.seed, "ssh-l1")%42) / 100.0
		l5 := float64(1+personaSeedUint64(s.seed, "ssh-l5")%28) / 100.0
		l15 := float64(1+personaSeedUint64(s.seed, "ssh-l15")%18) / 100.0
		users := 1 + int(personaSeedUint64(s.seed, "ssh-users")%2)
		userLabel := "1 user"
		if users > 1 {
			userLabel = fmt.Sprintf("%d users", users)
		}
		return fmt.Sprintf(" %s up %d days, %2d:%02d,  %s,  load average: %.2f, %.2f, %.2f\n",
			now.Format("15:04:05"), days, hours, mins, userLabel, l1, l5, l15), 0, false

	case "w", "who":
		return fmt.Sprintf("%s   pts/0    %s   %s   0.00s -bash\n", s.user, s.src.IP, time.Now().UTC().Format("15:04")), 0, false

	case "free":
		buffCache := s.mem.bufKB + s.mem.cacheKB
		used := s.mem.totalKB - s.mem.freeKB - buffCache
		if used < 0 {
			used = 0
		}
		shared := s.mem.totalKB / 320
		return fmt.Sprintf(
			"               total        used        free      shared  buff/cache   available\nMem:       %9d   %9d   %9d   %9d   %9d   %9d\nSwap:      %9d           0   %9d\n",
			s.mem.totalKB, used, s.mem.freeKB, shared, buffCache, s.mem.availKB, s.mem.swapKB, s.mem.swapKB,
		), 0, false

	case "df":
		human := false
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") && strings.Contains(a, "h") {
				human = true
			}
		}
		diskGB := 40 + int(personaSeedUint64(s.seed, "ssh-disk")%120)
		usedPct := 18 + int(personaSeedUint64(s.seed, "ssh-used")%45)
		totalKB := diskGB * 1024 * 1024
		usedKB := totalKB * usedPct / 100
		availKB := totalKB - usedKB
		if human {
			return fmt.Sprintf("Filesystem      Size  Used Avail Use%% Mounted on\n/dev/vda1       %3dG  %3dG  %3dG  %d%% /\ntmpfs           %3dG     0  %3dG   0%% /dev/shm\n",
				diskGB, diskGB*usedPct/100, diskGB-(diskGB*usedPct/100), usedPct, max(1, s.mem.totalKB/2097152), max(1, s.mem.totalKB/2097152)), 0, false
		}
		return fmt.Sprintf("Filesystem     1K-blocks     Used Available Use%% Mounted on\n/dev/vda1      %9d %8d %9d  %d%% /\ntmpfs            %7d        0   %7d   0%% /dev/shm\n",
			totalKB, usedKB, availKB, usedPct, s.mem.totalKB/2, s.mem.totalKB/2), 0, false

	case "history":
		var out strings.Builder
		for idx, item := range s.history {
			fmt.Fprintf(&out, "  %3d  %s\n", idx+1, item)
		}
		return out.String(), 0, false

	case "curl":
		target := ""
		if len(args) > 1 {
			target = args[len(args)-1]
		}
		if target == "" || strings.HasPrefix(target, "-") {
			return "curl: try 'curl --help' or 'curl --manual' for more information\n", 2, false
		}
		return fmt.Sprintf("curl: (7) Failed to connect to %s: Network is unreachable\n", target), 7, false

	case "wget":
		target := ""
		if len(args) > 1 {
			target = args[len(args)-1]
		}
		if target == "" || strings.HasPrefix(target, "-") {
			return "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n", 1, false
		}
		return fmt.Sprintf("Connecting to %s... failed: Network is unreachable.\n", target), 4, false

	default:
		return fmt.Sprintf("-bash: %s: command not found\n", args[0]), 127, false
	}
}

func (s *virtualShellSession) cmdLS(args []string) (string, int, bool) {
	showAll := false
	longFmt := false
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.ContainsAny(a, "aA") {
				showAll = true
			}
			if strings.Contains(a, "l") {
				longFmt = true
			}
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		targets = []string{s.cwd}
	}

	lsDate := time.Now().UTC().Add(-time.Duration(48+personaSeedUint64(s.seed, "ssh-mtime")%1200) * time.Hour).Format("Jan _2 15:04")
	var out strings.Builder
	code := 0
	for _, rawTarget := range targets {
		abs := s.resolvePath(rawTarget)
		if content, isFile := s.readFile(abs); isFile {
			if longFmt {
				fmt.Fprintf(&out, "-rw-r--r-- 1 %s %s %4d %s %s\n", s.user, s.user, len(content), lsDate, rawTarget)
			} else {
				fmt.Fprintf(&out, "%s\n", rawTarget)
			}
			continue
		}
		entries, ok := s.listDir(abs)
		if !ok {
			fmt.Fprintf(&out, "ls: cannot access '%s': No such file or directory\n", rawTarget)
			code = 2
			continue
		}
		var visible []vfsDirEntry
		if showAll {
			visible = append(visible,
				vfsDirEntry{Name: ".", IsDir: true, Size: 4096},
				vfsDirEntry{Name: "..", IsDir: true, Size: 4096},
			)
		}
		for _, e := range entries {
			if !showAll && strings.HasPrefix(e.Name, ".") {
				continue
			}
			visible = append(visible, e)
		}
		if longFmt {
			fmt.Fprintf(&out, "total %d\n", len(visible)*4)
			for _, e := range visible {
				owner := s.user
				group := s.user
				mode := "-rw-r--r--"
				links := 1
				entryDate := time.Now().UTC().Add(-time.Duration(24+personaSeedUint64(s.seed, "mtime|"+abs+"/"+e.Name)%2400) * time.Hour).Format("Jan _2 15:04")
				if e.IsDir {
					mode = "drwxr-xr-x"
					links = 2
					if abs == "/" || strings.HasPrefix(abs, "/etc") || strings.HasPrefix(abs, "/usr") || strings.HasPrefix(abs, "/var") || e.Name == ".." {
						owner = "root"
						group = "root"
						links = 2 + int(personaSeedUint64(s.seed, "lnk|"+e.Name)%5)
					}
					if e.Name == "tmp" {
						mode = "drwxrwxrwt"
					}
				} else if abs == "/etc" || abs == "/proc" || strings.HasPrefix(abs, "/etc/") || strings.HasPrefix(abs, "/proc/") {
					owner = "root"
					group = "root"
				}
				if abs == "/" && e.Name == "." {
					owner = "root"
					group = "root"
				}
				fmt.Fprintf(&out, "%s %2d %-6s %-6s %5d %s %s\n", mode, links, owner, group, e.Size, entryDate, e.Name)
			}
		} else {
			names := make([]string, 0, len(visible))
			for _, e := range visible {
				names = append(names, e.Name)
			}
			if len(names) > 0 {
				out.WriteString(strings.Join(names, "  ") + "\n")
			}
		}
	}
	return out.String(), code, false
}

func (s *virtualShellSession) cmdUname(args []string) string {
	if len(args) == 0 {
		return "Linux\n"
	}
	all, sys, node, rel, ver, mach, osName := false, false, false, false, false, false, false
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		for _, ch := range a[1:] {
			switch ch {
			case 'a':
				all = true
			case 's':
				sys = true
			case 'n':
				node = true
			case 'r':
				rel = true
			case 'v':
				ver = true
			case 'm', 'p', 'i':
				mach = true
			case 'o':
				osName = true
			}
		}
	}
	osLabel := "GNU/Linux"
	if s.distro.ID == "alpine" {
		osLabel = "Linux"
	}
	if all {
		return fmt.Sprintf("Linux %s %s %s x86_64 %s\n", s.host, s.distro.KernelRelease, s.distro.KernelVersion, osLabel)
	}
	var parts []string
	if sys {
		parts = append(parts, "Linux")
	}
	if node {
		parts = append(parts, s.host)
	}
	if rel {
		parts = append(parts, s.distro.KernelRelease)
	}
	if ver {
		parts = append(parts, s.distro.KernelVersion)
	}
	if mach {
		parts = append(parts, "x86_64")
	}
	if osName {
		parts = append(parts, osLabel)
	}
	if len(parts) == 0 {
		return "Linux\n"
	}
	return strings.Join(parts, " ") + "\n"
}

func (s *virtualShellSession) cmdGrep(args []string, stdin string, hasStdin bool) (string, int, bool) {
	ignoreCase := false
	var positional []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "i") {
				ignoreCase = true
			}
			continue
		}
		positional = append(positional, a)
	}
	if len(positional) == 0 {
		return "", 2, false
	}
	pattern := positional[0]
	if ignoreCase {
		pattern = strings.ToLower(pattern)
	}
	content := stdin
	if len(positional) > 1 {
		c, ok := s.readFile(s.resolvePath(positional[1]))
		if !ok {
			return fmt.Sprintf("grep: %s: No such file or directory\n", positional[1]), 2, false
		}
		content = c
	} else if !hasStdin {
		return "", 1, false
	}

	var matched []string
	for line := range strings.SplitSeq(strings.TrimSuffix(content, "\n"), "\n") {
		hay := line
		if ignoreCase {
			hay = strings.ToLower(line)
		}
		if strings.Contains(hay, pattern) {
			matched = append(matched, line)
		}
	}
	if len(matched) == 0 {
		return "", 1, false
	}
	return strings.Join(matched, "\n") + "\n", 0, false
}

// formatFTPDirectoryListing renders realistic UNIX `ls -l` lines for FTP LIST.
func (s *virtualShellSession) formatFTPDirectoryListing(absDir string) string {
	entries, ok := s.listDir(absDir)
	if !ok {
		return ""
	}
	var b strings.Builder
	nowStr := time.Now().UTC().Format("Jan 02 15:04")
	for _, e := range entries {
		if strings.HasPrefix(e.Name, ".") {
			continue
		}
		mode := "-rw-r--r--"
		links := 1
		if e.IsDir {
			mode = "drwxr-xr-x"
			links = 2
		}
		fmt.Fprintf(&b, "%s %3d ftp      ftp      %8d %s %s\r\n", mode, links, e.Size, nowStr, e.Name)
	}
	return b.String()
}
