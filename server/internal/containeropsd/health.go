package containeropsd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	healthcheckSocketTimeout = 2 * time.Second
	healthcheckPingTimeout   = 3 * time.Second
)

// CheckHealth 校验 containeropsd 监听 Unix Socket 可连接性及 Docker Engine /_ping 可达性。
func CheckHealth(ctx context.Context, cfg Config) error {
	if ctx == nil {
		ctx = context.Background()
	}
	fi, err := os.Lstat(cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("containerops socket 不可用 (%s): %w", cfg.SocketPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("containerops socket 不能为符号链接: %s", cfg.SocketPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("containerops socket 不是有效的 Unix Socket: %s", cfg.SocketPath)
	}

	conn, err := net.DialTimeout("unix", cfg.SocketPath, healthcheckSocketTimeout)
	if err != nil {
		return fmt.Errorf("无法连接 containerops socket (%s): %w", cfg.SocketPath, err)
	}
	_ = conn.Close()

	docker, err := NewDockerClient(cfg.DockerHost)
	if err != nil {
		return err
	}
	pingCtx, cancel := context.WithTimeout(ctx, healthcheckPingTimeout)
	defer cancel()
	if err := docker.Ping(pingCtx); err != nil {
		cause := classifyUnreachableCause(err)
		if cause == "permission_denied" {
			return fmt.Errorf(
				"Docker Engine 权限不足 (%s, cause=%s): %w; 请核对宿主机 /var/run/docker.sock 属组与 CONTAINEROPS_DOCKER_GID，以及 SELinux 标签",
				cfg.DockerHost, cause, err,
			)
		}
		return fmt.Errorf("Docker Engine 不可达 (%s, cause=%s): %w", cfg.DockerHost, cause, err)
	}
	return nil
}

// classifyUnreachableCause 对 Docker Engine 连接/探测错误做结构化归类（仅用于日志与诊断，不透传给 HTTP 客户端）。
func classifyUnreachableCause(err error) string {
	if err == nil {
		return "unreachable"
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return "permission_denied"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "permission denied") || strings.Contains(msg, "operation not permitted") {
		return "permission_denied"
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) || strings.Contains(msg, "no such file") {
		return "socket_not_found"
	}
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(msg, "connection refused") {
		return "connection_refused"
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) || strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "deadline exceeded") {
		return "timeout"
	}
	return "unreachable"
}
