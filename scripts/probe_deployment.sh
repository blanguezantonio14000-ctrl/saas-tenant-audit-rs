#!/usr/bin/env bash
# 服务器部署勘察脚本（只读，不修改任何东西）
# 登录后执行，一次性摸清部署结构与当前版本，为安全更新提供依据。
echo "===== 1. 基础信息 ====="
hostname; whoami; date -u '+%Y-%m-%dT%H:%M:%SZ'; uname -a
echo "磁盘:"; df -h / | tail -1
echo "内存:"; free -h 2>/dev/null | head -2 || true

echo "===== 2. 端口监听（Rust 服务 / 前端 / 网关 / DB） ====="
(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null) | grep -E ':(8080|8081|8082|5173|80|443|3306|3000|8000)\b' || echo "无匹配端口"

echo "===== 3. 相关进程 ====="
ps aux | grep -E 'tenant-service|audit-service|saas-tenant|node|vite|nginx|caddy|docker' | grep -v grep | head -30 || true

echo "===== 4. Docker 现状 ====="
if command -v docker >/dev/null 2>&1; then
  docker --version
  docker compose version 2>/dev/null || docker-compose version 2>/dev/null || true
  echo "--- 容器 ---"
  docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null | head -30
else
  echo "无 docker"
fi

echo "===== 5. systemd 现状 ====="
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=running 2>/dev/null | grep -iE 'tenant|audit|saas|nginx|caddy' || echo "无相关运行中服务"
else
  echo "无 systemctl"
fi

echo "===== 6. 常见部署目录 ====="
for d in /opt/saas-tenant-audit /opt/yuanheng /srv/saas-tenant-audit /data/saas-tenant-audit /var/www/saas-tenant-audit-web /home/*/saas-tenant-audit*; do
  [ -d "$d" ] && { echo "--- $d ---"; ls -la "$d" | head -20; }
done

echo "===== 7. MySQL Flyway 迁移版本（若能直连） ====="
if command -v mysql >/dev/null 2>&1; then
  echo "mysql 客户端存在，需凭据后查询 flyway_schema_history"
else
  echo "无 mysql 客户端"
fi

echo "===== 8. 网关配置线索 ====="
for f in /etc/nginx/conf.d/*.conf /etc/caddy/Caddyfile; do
  [ -f "$f" ] && { echo "--- $f ---"; grep -nE 'proxy_pass|listen|server_name|location' "$f" | head -20; }
done
