package middleware

import (
	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
)

// ClientIPHeader carries the resolved visitor address to gin's c.ClientIP().
const ClientIPHeader = "X-Rustdesk-Client-Ip"

// ClientIP must run before anything that calls c.ClientIP(). It always
// overwrites the header, so a value sent by the visitor never survives.
func ClientIP() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Header.Set(ClientIPHeader, global.ClientIP.Resolve(c.RemoteIP(), c.Request.Header))
		c.Next()
	}
}
