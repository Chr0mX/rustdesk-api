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

// What goes into each kind of alert. Names and ids that an app supplied about
// itself are shown as supplied.

// where marks an address as inside the network or out on the internet.
func where(ip string) string {
	p := net.ParseIP(ip)
	switch {
	case p == nil:
		return ip
	case p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast():
		return ip + " (LAN)"
	}
	return ip + " (internet)"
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

// named joins an app's self-chosen name with its id.
func named(name, id string) string {
	switch {
	case name == "":
		return id
	case id == "":
		return name
	}
	return name + " (" + id + ")"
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

// ConnectionStarted reports a session a registered device accepted. conn is the
// log entry, and uuid is what the report carried.
func (s *AlertService) ConnectionStarted(conn *model.AuditConn, uuid string, primary, second int) {
	target, ok := registered(conn.PeerId, uuid)
	if !ok {
		return
	}
	// Every session someone opens is worth its own alert. The app keeps its
	// session number when it reconnects by itself, so only that is held back.
	session := conn.SessionId
	if session == "" || session == "0" {
		session = "row " + strconv.FormatUint(uint64(conn.Id), 10)
	}
	key := strings.Join([]string{conn.PeerId, conn.FromPeer, strconv.Itoa(conn.Type), conn.Ip, session}, "|")
	s.Emit(EventConnection, key, func(a *Alert) {
		a.Title = "Someone connected to " + deviceName(target, conn.PeerId)
		a.Page = "/auditConn"
		a.Add("Device", describeDevice(target, conn.PeerId))
		a.Add("Signed in there as", target.Username)

		from := named(conn.FromName, conn.FromPeer)
		viewer := &model.Peer{}
		if conn.FromPeer != "" {
			viewer = AllService.PeerService.FindById(conn.FromPeer)
		}
		if viewer.RowId != 0 {
			from += ", ID of your device " + deviceName(viewer, conn.FromPeer)
		} else {
			from += ", not one of your devices"
		}
		a.Add("From", from)
		a.Add("Address", where(conn.Ip))
		if conn.Type >= 0 && conn.Type < len(sessionTypes) {
			a.Add("Session", sessionTypes[conn.Type])
		}
		how := primaryAuth[primary]
		if how != "" && secondAuth[second] != "" {
			how += " + " + secondAuth[second]
		}
		a.Add("Let in by", how)

		var before int64
		DB.Model(&model.AuditConn{}).Where("peer_id = ? and from_peer = ? and id <> ?", conn.PeerId, conn.FromPeer, conn.Id).Count(&before)
		if before == 0 {
			a.Add("Seen before", "No, first time in the connection log")
			if viewer.RowId == 0 {
				a.Level = LevelWarning
			}
		} else {
			a.Add("Seen before", fmt.Sprintf("Yes, %d earlier in the log", before))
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
	s.Emit(EventDeviceAlarm, key, func(a *Alert) {
		kind, known := alarmKinds[typ]
		if !known {
			kind.what, kind.level = typ, LevelWarning
		}
		a.Level = kind.level
		a.Title = "Connection blocked on " + deviceName(device, peerId)
		if typ == "session_scope" {
			a.Title = "Action blocked on " + deviceName(device, peerId)
		}
		a.Page = "/auditAlarm"
		a.Add("Device", describeDevice(device, peerId))
		a.Add("What happened", kind.what)
		a.Add("From", named(other.Name, other.Id))
		a.Add("Address", where(other.Ip))
		a.Add("Session", strings.ReplaceAll(other.ConnType, "_", " "))
		a.Add("Detail", other.Message)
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

	typ, event, level, title := "login_failed", EventLoginFailed, LevelWarning, "Failed sign-in"
	if banned {
		typ, event, level, title = "login_banned", EventLoginBanned, LevelCritical, "Address banned after failed sign-ins"
	}
	s.Record(&model.Alarm{Source: model.AlarmFromServer, Typ: typ, Ip: f.Ip, Info: clean(f.Username)}, f.Ip, true)

	// Passwords get typed into the name box, and alerts leave this server, so a
	// name is repeated only when it is a real account.
	account := "Unknown (no local account by that name)"
	if f.Username != "" && AllService.UserService.InfoByUsername(f.Username).Id != 0 {
		account = f.Username
	}
	s.Emit(event, f.Ip+"|"+account, func(a *Alert) {
		a.Level, a.Title, a.Page = level, title, "/auditAlarm"
		a.Add("Account", account)
		a.Add("Address", where(f.Ip))
		a.Add("Where", f.Door)
		a.Add("Reason", f.Reason)
		a.Add("Device", f.Device)
		switch {
		case banned:
			a.Add("Banned for", minutes(banFor))
		case failures > 0 && banAfter > 0:
			a.Add("Failures", fmt.Sprintf("%d of %d before a ban", failures, banAfter))
		case failures > 0:
			a.Add("Recent failures", strconv.Itoa(failures))
		}
	})
}

func minutes(d time.Duration) string {
	return fmt.Sprintf("%d minutes", int(d.Minutes()))
}

var clientNames = map[string]string{model.LoginLogClientWebAdmin: "Console", model.LoginLogClientWeb: "Web client"}

// SignedIn reports a new session. llog is already stored.
func (s *AlertService) SignedIn(u *model.User, llog *model.LoginLog) {
	s.Emit(EventSignIn, u.Username+"|"+llog.Ip+"|"+llog.Client, func(a *Alert) {
		a.Title, a.Page = "New sign-in by "+u.Username, "/loginLog"
		a.Add("Account", u.Username)
		a.Add("Address", where(llog.Ip))
		through := clientNames[llog.Client]
		if through == "" {
			through = "RustDesk app"
		}
		a.Add("Through", through)
		a.Add("Platform", llog.Platform)
		if llog.Uuid != "" {
			device := AllService.PeerService.FindByUuid(llog.Uuid)
			id := device.Id
			if id == "" {
				id = llog.DeviceId
			}
			a.Add("Device", describeDevice(device, id))
		}
		if llog.Type == model.LoginLogTypeOauth {
			a.Add("Method", "Single sign-on")
		} else {
			a.Add("Method", "Password")
			if AllService.TfaService.Enabled(u) {
				a.Add("Two-factor", "On")
			} else {
				a.Add("Two-factor", "Off")
			}
		}
		var before int64
		DB.Model(&model.LoginLog{}).Where("user_id = ? and ip = ? and id <> ?", u.Id, llog.Ip, llog.Id).Count(&before)
		if before == 0 {
			a.Level = LevelWarning
			a.Add("New address", "Yes, first sign-in from it")
		} else {
			a.Add("New address", "No")
		}
	})
}

// NewDevice reports the first system information a device sends.
func (s *AlertService) NewDevice(p *model.Peer, ip string) {
	s.Emit(EventNewDevice, p.Id, func(a *Alert) {
		a.Title, a.Page = "New device: "+deviceName(p, p.Id), "/user/peer"
		a.Add("Device", describeDevice(p, p.Id))
		a.Add("Signed in there as", p.Username)
		a.Add("Processor", p.Cpu)
		a.Add("Memory", p.Memory)
		a.Add("App version", p.Version)
		a.Add("Address", where(ip))
		if p.UserId != 0 {
			a.Add("Owner", AllService.UserService.InfoById(p.UserId).Username)
		}
	})
}

// SecurityChange reports a change to how an account can be signed in to.
func (s *AlertService) SecurityChange(key, title, page, username, ip string, extra ...AlertField) {
	s.Emit(EventSecurity, key, func(a *Alert) {
		a.Level, a.Title, a.Page = LevelWarning, title, page
		a.Add("Account", username)
		a.Add("Address", where(ip))
		for _, f := range extra {
			a.Add(f.Name, f.Value)
		}
	})
}

// sampleAlert lets "Send test" show the real layout.
func sampleAlert() Alert {
	a := Alert{Kind: "test", Level: LevelInfo, Title: "Test: someone connected to study-pc", At: time.Now()}
	a.Link = consoleLink("/auditConn")
	a.Add("Note", "This is a sample. Nothing happened.")
	a.Add("Device", "study-pc (555000111), Windows 11")
	a.Add("From", "Alex (111222333), not one of your devices")
	a.Add("Address", where("203.0.113.9"))
	a.Add("Session", "Remote desktop")
	a.Add("Let in by", "Permanent password")
	a.Add("Seen before", "No, first time in the connection log")
	return a
}
