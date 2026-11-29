# SKY VPN 自动签到

基于原 ElkAutoCheckin 的登录/签到流程改造，适配 `https://skyvpnx.com/`。

## 运行前配置

敏感信息只通过环境变量读取，不写入代码。

### 本地运行

1. 安装依赖：`python -m pip install -r requirements.txt`
2. 复制 `.env.example` 为 `.env`，填写站点域名、登录邮箱和登录密码。`.env` 已被 `.gitignore` 忽略。
3. 执行：`python main.py`

### GitHub Actions

在仓库 `Settings → Secrets and variables → Actions` 中添加两个 repository secret：

| Secret | 说明 |
| --- | --- |
| `USERNAME` | 登录邮箱 |
| `PASSWORD` | 登录密码 |

`DOMAIN` 不是必填；未配置时默认使用 `https://skyvpnx.com`，如需改用其他站点再添加该 secret。

提交后既可按 `0 */2 * * *` 定时运行，也可在 Actions 页面手动 `Run workflow`。

## 可选配置项

以下均通过环境变量或 `.env` 设置，代码内有默认值：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `LOGIN_PATH` | `/auth/login` | 登录接口 |
| `USER_PATH` | `/user` | 登录态校验页面 |
| `CHECKIN_PATH` | `/user/checkin` | 签到接口 |
| `REQUEST_TIMEOUT` | `15` | 单次请求超时秒数 |
| `MAX_RETRIES` | `3` | 单请求最大尝试次数 |
| `RETRY_BACKOFF` | `2` | 指数退避基数秒数 |
| `STATE_FILE` | `.state/checkin.json` | 本地“今日已签到”状态文件 |
| `LOG_FILE` | `.logs/checkin.log` | 日志文件 |
| `LOG_LEVEL` | `INFO` | 日志级别 |
| `FORCE_CHECKIN` | 空 | 设为 `1` 时忽略本地状态强制请求签到 |

## 行为说明

- 使用 `requests.Session` 维护 Cookie 登录态；登录后会请求 `/user` 校验会话。
- 签到后依据返回消息判断“成功 / 今日已签到”，并对服务器判定重复签到的情况视为成功退出。
- 本地状态文件记录当天日期，CI 中通过 `actions/cache` 在多次运行之间保留，避免重复请求。
- 网络错误、5xx、429、Cloudflare 验证页会按指数退避重试；认证失败不重试。
- 日志输出到控制台和文件，密码与 Cookie 会被自动脱敏。

> 注意：若站点启用了 Cloudflare 人机验证且拦截了数据中心 IP，脚本会明确记录该错误；此时需要从浏览器完成验证后复制 Cookie，或改用可信任的出口 IP。
