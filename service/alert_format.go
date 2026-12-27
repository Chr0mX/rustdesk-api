package service

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// How each destination lays an alert out, and how it is sent.

var levelStyle = map[string]struct {
	priority string // ntfy
	tag      string // ntfy, turned into an icon
}{
	LevelInfo:     {"default", "information_source"},
	LevelWarning:  {"high", "warning"},
	LevelCritical: {"urgent", "rotating_light"},
}

// defang stops outside text from turning into a link or a mention.
func defang(s string) string {
	return strings.NewReplacer("://", ":\u200b//", "@", "@\u200b").Replace(s)
}

func when(a Alert) string {
	return a.At.Format("2 Jan 2006 15:04 MST")
}

// write joins spans, opening and closing bold around each run of bold ones.
func write(spans []Span, open, close string, one func(Span) string) string {
	var b strings.Builder
	bold := false
	for _, s := range spans {
		if s.Bold != bold {
			bold = s.Bold
			if bold {
				b.WriteString(open)
			} else {
				b.WriteString(close)
			}
		}
		b.WriteString(one(s))
	}
	if bold {
		b.WriteString(close)
	}
	return b.String()
}

// plain is text with no markup and no sets of links.
func plain(spans []Span) string {
	out := write(spans, "", "", func(s Span) string {
		switch {
		case s.Link:
			return ""
		case s.Data:
			return defang(s.Text)
		}
		return s.Text
	})
	return strings.TrimSpace(out)
}

// raw is the text as it is, for programs.
func raw(spans []Span) string {
	out := write(spans, "", "", func(s Span) string {
		if s.Link {
			return ""
		}
		return s.Text
	})
	return strings.TrimSpace(out)
}

// lines is the plain form of the details, one per line.
func lines(a Alert) string {
	var b strings.Builder
	if summary := plain(a.Summary); summary != "" {
		b.WriteString(summary + "\n")
	}
	for _, f := range a.Fields {
		if value := plain(f.Value); value != "" {
			b.WriteString(plain(f.Name) + ": " + value + "\n")
		}
	}
	if footer := plain(a.Footer); footer != "" {
		b.WriteString(footer + " · ")
	}
	b.WriteString(when(a))
	return b.String()
}

func plainText(a Alert) string {
	s := plain(a.Title) + "\n" + lines(a)
	if a.Link != "" {
		s += "\n" + a.Link
	}
	return s
}

// linked says whether a field already carries the console link.
func linked(a Alert) bool {
	for _, f := range a.Fields {
		for _, s := range f.Value {
			if s.URL != "" && s.URL == a.Link {
				return true
			}
		}
	}
	return false
}

// inCode text is shown as typed, so it only has to be kept from ending early.
func inCode(s string) string { return strings.ReplaceAll(s, "`", "'") }

var discordEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "\\`", "|", `\|`,
	">", `\>`, "<", `\<`, "[", `\[`, "]", `\]`, "#", `\#`)

func discordText(s string) string { return discordEscaper.Replace(defang(s)) }

func discordSpan(s Span) string {
	switch {
	case s.URL != "":
		return "[" + s.Text + "](" + s.URL + ")"
	case s.Code:
		return "`" + inCode(s.Text) + "`"
	case s.Data:
		return discordText(s.Text)
	}
	return s.Text
}

func discordMarkup(spans []Span) string { return write(spans, "**", "**", discordSpan) }

// No mentions anywhere: device names end up in the text.
var noMentions = map[string]any{"parse": []string{}}

// discordCard is an embed, kept within Discord's limits: 256 characters for a
// title or name, 4096 for the description, 1024 for a value, 2048 for the
// footer, 25 fields and 6000 characters in all.
func discordCard(a Alert) any {
	title := truncate(discordMarkup(a.Title), 256)
	summary := truncate(discordMarkup(a.Summary), 4096)
	footer := truncate(raw(a.Footer), 2048)
	room := 6000 - len([]rune(title)) - len([]rune(summary)) - len([]rune(footer))

	fields := []map[string]any{}
	for _, f := range a.Fields {
		name, value := truncate(discordMarkup(f.Name), 256), truncate(discordMarkup(f.Value), 1024)
		room -= len([]rune(name)) + len([]rune(value))
		if len(fields) == 25 || room < 0 {
			break
		}
		fields = append(fields, map[string]any{"name": name, "value": value, "inline": f.Inline})
	}
	embed := map[string]any{"title": title, "color": a.Colour, "fields": fields, "timestamp": a.At.UTC().Format(time.RFC3339)}
	if summary != "" {
		embed["description"] = summary
	}
	if footer != "" {
		embed["footer"] = map[string]any{"text": footer}
	}
	if a.Link != "" {
		embed["url"] = a.Link
	}
	body := map[string]any{"embeds": []any{embed}, "allowed_mentions": noMentions}
	if a.Sender != "" {
		body["username"] = a.Sender
	}
	return body
}

func discordPlain(a Alert) any {
	return map[string]any{"content": truncate(discordText(plainText(a)), 2000), "allowed_mentions": noMentions}
}

var angleEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func slackSpan(s Span) string {
	switch {
	case s.URL != "":
		return "<" + s.URL + "|" + angleEscaper.Replace(s.Text) + ">"
	case s.Code:
		return "`" + angleEscaper.Replace(inCode(s.Text)) + "`"
	case s.Data:
		return angleEscaper.Replace(defang(s.Text))
	}
	return angleEscaper.Replace(s.Text)
}

func slackMarkup(spans []Span) string { return write(spans, "*", "*", slackSpan) }

// slackBlocks is a header, the summary, then sections of at most 10 fields.
func slackBlocks(a Alert) any {
	title := plain(a.Title)
	section := func(text string) map[string]any {
		return map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": truncate(text, 3000)}}
	}
	blocks := []any{map[string]any{"type": "header",
		"text": map[string]any{"type": "plain_text", "text": truncate(title, 150)}}}
	if summary := slackMarkup(a.Summary); summary != "" {
		blocks = append(blocks, section(summary))
	}
	var fields []any
	for i, f := range a.Fields {
		fields = append(fields, map[string]any{"type": "mrkdwn",
			"text": truncate("*"+slackMarkup(f.Name)+"*\n"+slackMarkup(f.Value), 2000)})
		if len(fields) == 10 || i == len(a.Fields)-1 {
			blocks = append(blocks, map[string]any{"type": "section", "fields": fields})
			fields = nil
		}
	}
	foot := when(a)
	if footer := slackMarkup(a.Footer); footer != "" {
		foot = footer + "  ·  " + foot
	}
	if a.Link != "" && !linked(a) {
		foot = "<" + a.Link + "|Open in console>  ·  " + foot
	}
	blocks = append(blocks, section(foot))
	// "text" is what a notification shows.
	return map[string]any{"text": angleEscaper.Replace(title), "blocks": blocks}
}

func slackPlain(a Alert) any {
	return map[string]any{"text": angleEscaper.Replace(plainText(a))}
}

// htmlSpan serves Telegram and email, which both take <b>, <code> and <a>.
func htmlSpan(s Span) string {
	switch {
	case s.URL != "":
		return `<a href="` + html.EscapeString(s.URL) + `">` + angleEscaper.Replace(s.Text) + "</a>"
	case s.Code:
		return "<code>" + angleEscaper.Replace(inCode(s.Text)) + "</code>"
	case s.Data:
		return angleEscaper.Replace(defang(s.Text))
	}
	return angleEscaper.Replace(s.Text)
}

func htmlMarkup(spans []Span) string { return write(spans, "<b>", "</b>", htmlSpan) }

func telegramHTML(a Alert, chat string) any {
	var b strings.Builder
	b.WriteString("<b>" + angleEscaper.Replace(plain(a.Title)) + "</b>\n")
	if summary := htmlMarkup(a.Summary); summary != "" {
		b.WriteString(summary + "\n")
	}
	b.WriteString("\n")
	for _, f := range a.Fields {
		b.WriteString("<b>" + angleEscaper.Replace(plain(f.Name)) + ":</b> " + htmlMarkup(f.Value) + "\n")
	}
	b.WriteString("\n")
	if footer := htmlMarkup(a.Footer); footer != "" {
		b.WriteString(footer + " · ")
	}
	b.WriteString(when(a))
	if a.Link != "" && !linked(a) {
		b.WriteString("\n<a href=\"" + html.EscapeString(a.Link) + "\">Open in console</a>")
	}
	return map[string]any{"chat_id": chat, "text": b.String(), "parse_mode": "HTML",
		"link_preview_options": map[string]any{"is_disabled": true}}
}

func telegramPlain(a Alert, chat string) any {
	return map[string]any{"chat_id": chat, "text": truncate(plainText(a), 4096)}
}

func genericBody(a Alert) any {
	fields := []map[string]string{}
	for _, f := range a.Fields {
		if value := raw(f.Value); value != "" {
			fields = append(fields, map[string]string{"name": raw(f.Name), "value": value})
		}
	}
	body := map[string]any{"event": a.Kind, "title": raw(a.Title), "summary": raw(a.Summary), "message": lines(a),
		"time": a.At.UTC().Format(time.RFC3339), "level": a.Level, "colour": a.Colour, "fields": fields, "footer": raw(a.Footer)}
	if a.Link != "" {
		body["link"] = a.Link
	}
	return body
}

// Test sends a sample connection alert, worded as it is laid out now.
func (s *AlertService) Test(st AlertSettings) []string {
	return s.TestAlert(st, Sample(EventConnection, s.Layouts()[EventConnection]))
}

// TestAlert sends a made-up alert to every enabled destination, marked so it
// cannot be taken for a real one, and returns what failed.
func (s *AlertService) TestAlert(st AlertSettings, a Alert) []string {
	a.Title = append([]Span{{Text: "Test: "}}, a.Title...)
	var failed []string
	for _, err := range s.deliver(st, a) {
		failed = append(failed, err.Error())
	}
	return failed
}

func (s *AlertService) deliver(st AlertSettings, a Alert) []error {
	var errs []error
	if st.Email.Enabled {
		if err := sendMail(st.Email, a); err != nil {
			errs = append(errs, fmt.Errorf("email: %w", err))
		}
	}
	for _, w := range st.Webhooks {
		if !w.Enabled {
			continue
		}
		if err := s.post(w, a); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", w.Type, err))
		}
	}
	return errs
}

func (s *AlertService) post(w Webhook, a Alert) error {
	switch w.Type {
	case "discord":
		return sendRich(w.SecretURL, discordCard(a), discordPlain(a))
	case "slack":
		return sendRich(w.SecretURL, slackBlocks(a), slackPlain(a))
	case "telegram":
		base := s.TelegramBase
		if base == "" {
			base = "https://api.telegram.org"
		}
		return sendRich(base+"/bot"+w.BotToken+"/sendMessage", telegramHTML(a, w.ChatId), telegramPlain(a, w.ChatId))
	case "ntfy":
		headers := map[string]string{
			"Title":    mime.BEncoding.Encode("utf-8", plain(a.Title)),
			"Priority": levelStyle[a.Level].priority,
			"Tags":     levelStyle[a.Level].tag,
		}
		if a.Link != "" {
			headers["Click"] = a.Link
		}
		return send(w.SecretURL, []byte(lines(a)), headers)
	case "generic":
		return sendJSON(w.SecretURL, genericBody(a))
	}
	return errors.New("unknown webhook type")
}

// sendRich falls back to plain text, so that a formatting mistake never loses
// an alert. The plain form drops the sender name too, in case it was refused.
func sendRich(url string, rich, plain any) error {
	err := sendJSON(url, rich)
	var refused statusError
	if !errors.As(err, &refused) || refused != http.StatusBadRequest {
		return err
	}
	if err := sendJSON(url, plain); err != nil {
		return err
	}
	return errors.New("the formatted message was refused, so it was sent as plain text")
}

func sendJSON(url string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return send(url, b, map[string]string{"Content-Type": "application/json"})
}

type statusError int

func (e statusError) Error() string { return "answered " + strconv.Itoa(int(e)) }

var webhookClient = &http.Client{
	Timeout: 10 * time.Second,
	// A redirect would carry the message, and the secret URL's purpose, elsewhere.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func send(url string, body []byte, headers map[string]string) error {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address is not valid")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := webhookClient.Do(req)
	if err != nil {
		// The error text would repeat the secret URL.
		return errors.New("could not reach the server")
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return statusError(res.StatusCode)
	}
	return nil
}

func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func emailHTML(a Alert) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html><body style="margin:0;padding:24px 12px;background:#f3f4f6;font-family:Arial,Helvetica,sans-serif;color:#111827">
<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%%;max-width:560px;margin:0 auto;background:#ffffff;border-top:6px solid #%06x;border-radius:8px">
<tr><td style="padding:20px 24px 8px;font-size:18px;font-weight:bold">%s</td></tr>
`, a.Colour, angleEscaper.Replace(plain(a.Title)))
	if summary := htmlMarkup(a.Summary); summary != "" {
		fmt.Fprintf(&b, "<tr><td style=\"padding:0 24px 12px;font-size:14px\">%s</td></tr>\n", summary)
	}
	b.WriteString("<tr><td style=\"padding:0 24px\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" style=\"width:100%;font-size:14px\">\n")
	row := func(name, value string) {
		fmt.Fprintf(&b, `<tr><td style="padding:7px 16px 7px 0;color:#6b7280;white-space:nowrap;vertical-align:top;border-top:1px solid #e5e7eb">%s</td><td style="padding:7px 0;border-top:1px solid #e5e7eb;word-break:break-word;white-space:pre-line">%s</td></tr>
`, name, value)
	}
	for _, f := range a.Fields {
		row(angleEscaper.Replace(plain(f.Name)), htmlMarkup(f.Value))
	}
	row("When", when(a))
	b.WriteString("</table></td></tr>\n<tr><td style=\"padding:16px 24px 20px;font-size:12px;color:#6b7280\">")
	if a.Link != "" && !linked(a) {
		fmt.Fprintf(&b, `<p><a href="%s">Open in console</a></p>`, html.EscapeString(a.Link))
	}
	b.WriteString(htmlMarkup(a.Footer) + "</td></tr>\n</table></body></html>\n")
	return b.String()
}

// mailContent is the same alert as plain text and as HTML.
func mailContent(a Alert) (contentType string, body []byte) {
	var buf bytes.Buffer
	parts := multipart.NewWriter(&buf)
	for _, p := range []struct{ kind, text string }{{"text/plain", lines(a) + "\n" + a.Link}, {"text/html", emailHTML(a)}} {
		w, err := parts.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {p.kind + "; charset=UTF-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			continue // a buffer does not fail to be written to
		}
		q := quotedprintable.NewWriter(w)
		q.Write([]byte(p.text))
		q.Close()
	}
	parts.Close()
	return "multipart/alternative; boundary=" + parts.Boundary(), buf.Bytes()
}

func sendMail(es EmailSettings, a Alert) error {
	addr := net.JoinHostPort(es.Host, strconv.Itoa(es.Port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	implicitTLS := es.Port == 465
	if implicitTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: es.Host})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, es.Host)
	if err != nil {
		return err
	}
	if !implicitTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: es.Host}); err != nil {
				return err
			}
		}
	}
	if es.Username != "" {
		// PlainAuth itself refuses to send a password over an unencrypted link.
		if err := c.Auth(smtp.PlainAuth("", es.Username, es.Password, es.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(oneLine(es.From)); err != nil {
		return err
	}
	var to []string
	for _, r := range strings.Split(es.To, ",") {
		if r = strings.TrimSpace(oneLine(r)); r != "" {
			to = append(to, r)
			if err := c.Rcpt(r); err != nil {
				return err
			}
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	contentType, body := mailContent(a)
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: =?UTF-8?q?%s?=\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: %s\r\n\r\n",
		oneLine(es.From), strings.Join(to, ", "), qEncode(plain(a.Title)), time.Now().Format(time.RFC1123Z), contentType)
	w.Write(body)
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// qEncode encodes a header word so that any character survives.
func qEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(oneLine(s)) {
		switch {
		case c == ' ':
			b.WriteByte('_')
		case c > 32 && c < 127 && c != '=' && c != '?' && c != '_':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "=%02X", c)
		}
	}
	return b.String()
}
