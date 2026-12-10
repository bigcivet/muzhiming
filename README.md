[English version](README_EN.md)

# Muzhiming （墓志铭）

一款自带结局的日记应用。每天写一点；如果你超过自己设定的期限没有动静，应用会发提醒邮件；如果还是没有回应，它会请 AI 根据你的日记写一篇墓志铭，发送给你指定的人。

两种成文：

- 简短墓志铭。
- 按时间线分章节的长篇人生回顾。

线上地址：https://ny.aisort.cc.cd/

## 技术栈

- 后端：纯 Python 3 标准库，无第三方依赖。SQLite 存储。
- 前端：单个静态 HTML 文件（另有一个独立的管理页）。
- 经 nginx 反代，以 systemd 服务运行。
- AI：AMD DeepSeek-V4-Flash。邮件：Resend。

## 运行

```bash
python3 server.py   # 监听 127.0.0.1:8000
```

后端从仓库以外的文件读取密钥，仓库里没有任何密钥：

- `/root/.config/amd/api_key` — LLM API 密钥
- `/root/.config/resend/api_key` — Resend API 密钥
- `/root/.config/muzhiming/cron_secret` — 每日提醒定时任务的密钥
- `/root/.config/muzhiming/admin_password_hash` — 管理员密码的 pbkdf2 哈希

SQLite 数据库：`/var/lib/muzhiming/muzhiming.db`。

## 部署

- `deploy/muzhiming-api.service` — systemd 服务单元（运行后端）。
- `deploy/nginx-muzhiming.conf` — nginx 站点配置：HTTPS、静态前端，`/api/` 反代到后端，并转发 `CF-Connecting-IP` 用于限流。
- `index.html` 作为站点根目录。`admin.html` 请放在一个猜不到的路径下；它有独立的管理员密码，与用户账号分开。

## 其他说明

- 注册会拦截一次性邮箱域名，密码强度须达到 3 分以上。
- 验证码发送有按 IP 与全局的限流。
- 摘要对已结束的周、月、年自动生成，分层压缩，生成时只读摘要加最多 10 篇重要日记原文。
