package config

type Gin struct {
	ApiAddr       string `mapstructure:"api-addr"`
	AdminAddr     string `mapstructure:"admin-addr"`
	Mode          string
	ResourcesPath string `mapstructure:"resources-path"`
	TrustProxy    string `mapstructure:"trust-proxy"`
	// ClientIpHeader is the header a trusted proxy passes the visitor address
	// in: blank/X-Forwarded-For, or CF-Connecting-IP behind Cloudflare.
	ClientIpHeader string `mapstructure:"client-ip-header"`
}
