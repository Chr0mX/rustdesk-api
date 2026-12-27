package service

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/utils"
)

// What is known about each kind of event. Names and ids that an app supplied
// about itself are passed on as supplied.

func isLocal(p net.IP) bool {
	return p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast()
}

func addressDetails(d *Draft, ip string) {
	d.Set("ip", ip)
	if p := net.ParseIP(ip); p != nil && isLocal(p) {
		d.Set("ip_type", "LAN")
	} else if p != nil {
		d.Set("ip_type", "internet")
	}
}

// lookupLinks are services that say more about a public address. Nothing is
// sent to them unless someone opens a link.
func lookupLinks(ip string) [][2]string {
	p := net.ParseIP(ip)
	if p == nil || isLocal(p) {
		return nil
	}
	a := p.String()
	return [][2]string{
		{"IPInfo", "https://ipinfo.io/" + a + "/json"},
		{"AbuseIPDB", "https://www.abuseipdb.com/check/" + a},
		{"IP2Location", "https://api.ip2location.io/?ip=" + a},
	}
}

func consoleLink(page string) string {
	if page == "" || Config == nil || Config.Rustdesk.ApiServer == "" {
		return ""
	}
	return strings.TrimRight(Config.Rustdesk.ApiServer, "/") + "/_admin/#" + page
}

// deviceName is what a person would call a device.
func deviceName(p *model.Peer, id string) string {
	switch {
	case p.Alias != "":
		return p.Alias
	case p.Hostname != "":
		return p.Hostname
	}
	return id
}

func describeDevice(p *model.Peer, id string) string {
	s := id
	if name := deviceName(p, id); name != id {
		s = name + " (" + id + ")"
	}
	if p.Os != "" {
		s += ", " + p.Os
	}
	return s
}

func deviceDetails(d *Draft, p *model.Peer, id string) {
	d.Set("device", deviceName(p, id))
	d.Set("device_id", id)
	d.Set("os", p.Os)
	d.Set("pc_user", p.Username)
}

func pcDetails(d *Draft, p *model.Peer) {
	d.Set("app_version", p.Version)
	d.Set("cpu", p.Cpu)
	d.Set("memory", p.Memory)
	owner := ""
	if p.UserId != 0 {
		owner = AllService.UserService.InfoById(p.UserId).Username
	}
	d.Set("owner", owner)
	var all []string
	if p.Version != "" {
		all = append(all, "RustDesk "+p.Version)
	}
	for _, s := range []string{p.Cpu, p.Memory} {
		if s != "" {
			all = append(all, s)
		}
	}
	if owner != "" {
		all = append(all, "owner "+owner)
	}
	d.Set("pc", strings.Join(all, " · "))
}

// registered finds the device a report claims to come from, and says whether the
// report carries that device's uuid.
func registered(id, uuid string) (*model.Peer, bool) {
	if id == "" {
		return &model.Peer{}, false
	}
	p := AllService.PeerService.FindById(id)
	return p, p.RowId != 0 && p.Uuid != "" && p.Uuid == uuid
}

var sessionTypes = []string{"Remote desktop", "File transfer", "TCP tunnel", "View camera", "Terminal"}

// How the app says a connection was let in.
var (
	primaryAuth = map[int]string{1: "Click to accept", 2: "One-time password", 3: "Permanent password", 4: "Switch sides"}
	secondAuth  = map[int]string{1: "two-factor code", 2: "trusted device"}
)

func day(t time.Time) string { return t.Format("2 Jan 2006") }

// historyDetails says what the connection log and sign-in log remember about
// whoever connected. conn is the entry for this connection.
func historyDetails(d *Draft, conn *model.AuditConn) (firstHere bool) {
	id := conn.FromPeer
	if id == "" {
		return false
	}
	count := func(where string, args ...any) (n int64) {
		DB.Model(&model.AuditConn{}).Where("from_peer = ? and id <> ?", id, conn.Id).Where(where, args...).Count(&n)
		return
	}
	here := count("peer_id = ?", conn.PeerId)
	d.Set("earlier", strconv.FormatInt(here, 10))

	entry := func(order string) *model.AuditConn {
		row := &model.AuditConn{}
		DB.Where("from_peer = ? and id <> ?", id, conn.Id).Order(order).Limit(1).Find(row)
		return row
	}
	first := entry("id asc")
	if first.Id == 0 {
		d.Set("history", "First time in the connection log")
		d.Set("address_history", "new address")
	} else {
		last := entry("id desc")
		d.Set("first_seen", day(time.Time(first.CreatedAt)))
		d.Set("last_seen", day(time.Time(last.CreatedAt)))
		address := "known address"
		if count("ip = ?", conn.Ip) == 0 {
			address = "new address"
		}
		d.Set("address_history", address)
		times := fmt.Sprintf("%d earlier to this PC", here)
		if here == 0 {
			times = "First time on this PC"
		}
		d.Set("history", fmt.Sprintf("%s · first seen %s · last %s · %s", times,
			day(time.Time(first.CreatedAt)), day(time.Time(last.CreatedAt)), address))
	}

	login := &model.LoginLog{}
	DB.Where("device_id = ?", id).Order("id desc").Limit(1).Find(login)
	if login.UserId != 0 {
		d.Set("console_account", AllService.UserService.InfoById(login.UserId).Username)
	}
	return here == 0
}

func sessionDetails(d *Draft, fromName, fromId string) {
	d.Set("from_name", fromName)
	d.Set("from_id", fromId)
	from := fromName
	if from == "" {
		from = fromId
	}
	d.Set("from", from)
}

// ConnectionStarted reports a session a registered device accepted. conn is the
// log entry, and uuid is what the report carried.
func (s *AlertService) ConnectionStarted(conn *model.AuditConn, uuid string, primary, second int) {
	target, ok := registered(conn.PeerId, uuid)
	if !ok {
		return
	}
	key := strings.Join([]string{conn.PeerId, conn.FromPeer, strconv.Itoa(conn.Type), conn.Ip}, "|")
	s.Emit(EventConnection, key, func(d *Draft) {
		d.Page = "/auditConn"
		deviceDetails(d, target, conn.PeerId)
		pcDetails(d, target)
		sessionDetails(d, conn.FromName, conn.FromPeer)
		addressDetails(d, conn.Ip)
		if conn.Type >= 0 && conn.Type < len(sessionTypes) {
			d.Set("session", sessionTypes[conn.Type])
		}
		how := primaryAuth[primary]
		if how != "" && secondAuth[second] != "" {
			how += " + " + secondAuth[second]
		}
		d.Set("auth", how)

		viewer := &model.Peer{}
		if conn.FromPeer != "" {
			viewer = AllService.PeerService.FindById(conn.FromPeer)
		}
		if viewer.RowId != 0 {
			d.Set("own_device", deviceName(viewer, conn.FromPeer))
		}
		if historyDetails(d, conn) && viewer.RowId == 0 {
			d.New, d.Level = true, LevelWarning
		}
	})
}

var alarmKinds = map[string]struct{ what, level string }{
	"ip_blocked":           {"Address not on the allowed list", LevelWarning},
	"id_blocked":           {"ID not on the allowed list", LevelWarning},
	"thirty_attempts":      {"More than 30 wrong passwords", LevelCritical},
	"six_attempts":         {"6 wrong passwords in a minute", LevelWarning},
	"ipv6_attempts":        {"Too many tries from one network", LevelCritical},
	"terminal_backoff":     {"Terminal sign-in slowed down after failures", LevelWarning},
	"terminal_concurrency": {"Too many terminal sign-ins at once", LevelWarning},
	"session_scope":        {"Tried something the session did not allow", LevelCritical},
}

// Blocked records a connection a device says it refused. info is the app's JSON
// about the other side; sender is the address the report came from.
func (s *AlertService) Blocked(typ, peerId, uuid, info, sender string) {
	other := struct {
		Ip       string `json:"ip"`
		Id       string `json:"id"`
		Name     string `json:"name"`
		ConnType string `json:"conn_type"`
		Message  string `json:"message"`
	}{}
	_ = json.Unmarshal([]byte(info), &other) // whatever is missing stays empty
	if net.ParseIP(other.Ip) == nil {
		other.Ip = ""
	}
	device, verified := registered(peerId, uuid)
	s.Record(&model.Alarm{Source: model.AlarmFromDevice, Typ: typ, PeerId: peerId, Ip: other.Ip, Info: info}, sender, verified)
	if !verified {
		return
	}
	key := strings.Join([]string{peerId, typ, other.Ip, other.Id}, "|")
	s.Emit(EventDeviceAlarm, key, func(d *Draft) {
		kind, known := alarmKinds[typ]
		if !known {
			kind.what, kind.level = typ, LevelWarning
		}
		d.Level, d.Page = kind.level, "/auditAlarm"
		d.Set("what", kind.what)
		deviceDetails(d, device, peerId)
		pcDetails(d, device)
		sessionDetails(d, other.Name, other.Id)
		addressDetails(d, other.Ip)
		d.Set("session", strings.ReplaceAll(other.ConnType, "_", " "))
		d.Set("detail", other.Message)
	})
}

// FailedLogin is what a sign-in endpoint knows about an attempt it refused.
type FailedLogin struct {
	Ip       string
	Username string
	Door     string // where they tried
	Reason   string
	Device   string // the app's description of itself
}

// LoginFailed records a refused sign-in. Call it after the limiter has counted
// the attempt.
func (s *AlertService) LoginFailed(limiter *utils.LoginLimiter, f FailedLogin) {
	banned, _ := limiter.CheckSecurityStatus(f.Ip)
	failures, banAfter, banFor := limiter.Status(f.Ip)

	typ, event, level := "login_failed", EventLoginFailed, LevelWarning
	if banned {
		typ, event, level = "login_banned", EventLoginBanned, LevelCritical
	}
	s.Record(&model.Alarm{Source: model.AlarmFromServer, Typ: typ, Ip: f.Ip, Info: clean(f.Username)}, f.Ip, true)

	// Passwords get typed into the name box, and alerts leave this server, so a
	// name is repeated only when it is a real account.
	account := "an unknown name"
	if f.Username != "" && AllService.UserService.InfoByUsername(f.Username).Id != 0 {
		account = f.Username
	}
	s.Emit(event, f.Ip+"|"+account, func(d *Draft) {
		d.Level, d.Page = level, "/auditAlarm"
		d.Set("account", account)
		addressDetails(d, f.Ip)
		d.Set("where", f.Door)
		d.Set("reason", f.Reason)
		d.Set("client_device", f.Device)
		switch {
		case banned:
			d.Set("ban_time", fmt.Sprintf("%d minutes", int(banFor.Minutes())))
		case failures > 0 && banAfter > 0:
			d.Set("failures", fmt.Sprintf("%d of %d before a ban", failures, banAfter))
		case failures > 0:
			d.Set("failures", strconv.Itoa(failures))
		}
	})
}

var clientNames = map[string]string{model.LoginLogClientWebAdmin: "Console", model.LoginLogClientWeb: "Web client"}

// SignedIn reports a new session. llog is already stored.
func (s *AlertService) SignedIn(u *model.User, llog *model.LoginLog) {
	s.Emit(EventSignIn, u.Username+"|"+llog.Ip+"|"+llog.Client, func(d *Draft) {
		d.Page = "/loginLog"
		d.Set("account", u.Username)
		addressDetails(d, llog.Ip)
		through := clientNames[llog.Client]
		if through == "" {
			through = "RustDesk app"
		}
		d.Set("through", through)
		d.Set("platform", llog.Platform)
		if llog.Uuid != "" {
			device := AllService.PeerService.FindByUuid(llog.Uuid)
			id := device.Id
			if id == "" {
				id = llog.DeviceId
			}
			d.Set("client_device", describeDevice(device, id))
		}
		if llog.Type == model.LoginLogTypeOauth {
			d.Set("method", "Single sign-on")
		} else {
			d.Set("method", "Password")
			if AllService.TfaService.Enabled(u) {
				d.Set("two_factor", "On")
			} else {
				d.Set("two_factor", "Off")
			}
		}
		var before int64
		DB.Model(&model.LoginLog{}).Where("user_id = ? and ip = ? and id <> ?", u.Id, llog.Ip, llog.Id).Count(&before)
		if before == 0 {
			d.New, d.Level = true, LevelWarning
			d.Set("address_history", "new, first sign-in from it")
		} else {
			d.Set("address_history", "known")
		}
	})
}

// NewDevice reports the first system information a device sends.
func (s *AlertService) NewDevice(p *model.Peer, ip string) {
	s.Emit(EventNewDevice, p.Id, func(d *Draft) {
		d.Page = "/user/peer"
		deviceDetails(d, p, p.Id)
		pcDetails(d, p)
		addressDetails(d, ip)
	})
}

// SecurityChange reports a change to how an account can be signed in to. extra
// may name the token and when it expires.
func (s *AlertService) SecurityChange(key, change, page, username, ip string, extra map[string]string) {
	s.Emit(EventSecurity, key, func(d *Draft) {
		d.Level, d.Page = LevelWarning, page
		d.Set("change", change)
		d.Set("account", username)
		addressDetails(d, ip)
		for name, value := range extra {
			d.Set(name, value)
		}
	})
}

// samples are made-up details, so a layout can be seen before anything happens.
var samples = map[string]string{
	"account": "admin", "address_history": "known address", "app_version": "1.4.3", "auth": "Permanent password",
	"ban_time": "30 minutes", "change": "Two-factor sign-in turned off", "client_device": "study-pc (555000111), Windows 11",
	"console_account": "admin", "cpu": "Example CPU, 8/8 cores", "detail": "Tried to use the clipboard",
	"device": "study-pc", "device_id": "555000111", "earlier": "12", "expires": "1 Mar 2027", "failures": "2 of 10 before a ban",
	"first_seen": "3 Jan 2026", "from": "Alex", "from_id": "111222333", "from_name": "Alex",
	"history": "12 earlier to this PC · first seen 3 Jan 2026 · last 9 Jan 2026 · known address",
	"ip":      "203.0.113.9", "ip_type": "internet", "last_seen": "9 Jan 2026", "memory": "16GB", "method": "Password",
	"os": "windows / Windows 11", "own_device": "my-laptop", "owner": "admin", "pc": "RustDesk 1.4.3 · Example CPU · 16GB · owner admin",
	"pc_user": "alex", "platform": "windows", "reason": "Wrong username or password", "session": "Remote desktop",
	"through": "Console", "token": "monitoring", "two_factor": "On", "what": "6 wrong passwords in a minute", "where": "Console",
}

var samplePages = map[string]string{EventConnection: "/auditConn", EventDeviceAlarm: "/auditAlarm", EventLoginFailed: "/auditAlarm",
	EventLoginBanned: "/auditAlarm", EventSignIn: "/loginLog", EventNewDevice: "/user/peer", EventSecurity: "/my/security"}

// Sample words a made-up event with a layout.
func Sample(kind string, l Layout) Alert {
	d := &Draft{Details: map[string]string{}, Level: LevelInfo, Page: samplePages[kind]}
	for _, name := range AlertDetails[kind] {
		d.Set(name, samples[name])
	}
	return Render(kind, l, d, time.Now())
}
