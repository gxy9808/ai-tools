# gemini-transfer (`gh-jump-bridge`)

通过私有 GitHub 仓库在**本地 Mac** 与**远端服务器/跳板机**之间建立低延迟、纯出网的命令控制与文件传输通道（Python 3.8+ 标准库零依赖）。

## 架构概览

```text
[本地 Mac]                     [私有 GitHub 仓库]           [远端服务器 / 跳板机]       [后端 NPU/GPU 节点]
  jumpctl.py           ─HTTPS▶  Issue 评论 RPC     ◀─HTTPS─  jump_agent.py        ─SSH─▶  node-0 ... node-N
  config.json          ◀HTTPS─  孤立 Blob / Assets ─HTTPS─▶  (ETag 轮询, 零依赖)
  nodes.json (仅本地)
```

- **9 个基础原语**：`ping`、`exec`、`job_start`、`job_list`、`job_status`、`job_logs`、`job_stop`、`file_put`、`file_get`
- **三级防膨胀传输**：`≤42 KB` 评论内联（gzip+base64）、`42 KB–40 MB` 孤立 Git Blob、`>40 MB`（最高 2 GB）Release Assets（下载后自动清理 + `gc`）
- **四层安全防护**：私有仓库最小权限 Fine-Grained PAT + 作者白名单 + `HMAC-SHA256` 签名/300s 防重放 + 输出敏感信息自动脱敏

## 三步快速部署

### 第 1 步：本地 Mac 初始化
1. 前往 https://github.com/settings/personal-access-tokens/new 创建一个 Fine-Grained PAT：
   - **Repository access**：`Only select repositories` → 选择 `gxy9808/ai-tools`
   - **Repository permissions**：`Issues: Read and write`、`Contents: Read and write`
2. 在本机 `gemini-transfer` 目录下初始化本地配置（自动生成 64 位 `HMAC` 密钥并输出远端 `.env` 模板）：
   ```bash
   python3 jumpctl.py init \
     --repo gxy9808/ai-tools \
     --allowed-user gxy9808 \
     --token github_pat_你的Token
   ```

### 第 2 步：远端服务器启动常驻 Agent（无需 `pip install`）
```bash
git clone --depth 1 https://github.com/gxy9808/ai-tools.git ~/ai-tools
cd ~/ai-tools/gemini-transfer

# 将第 1 步输出的 .env 内容写入本地 .env
cat > .env <<'EOF'
GH_BRIDGE_REPO=gxy9808/ai-tools
GH_BRIDGE_TOKEN=github_pat_你的Token
GH_BRIDGE_HMAC_SECRET=<第1步生成的64位HMAC密钥>
GH_BRIDGE_ALLOWED_USERS=gxy9808
GH_BRIDGE_AGENT_ID=jump-01
GH_BRIDGE_STATE_DIR=~/.gh-jump-bridge
GH_BRIDGE_MAX_WORKERS=4
GH_BRIDGE_MAX_GET_MB=200
GH_BRIDGE_POLL_ACTIVE=1.5
GH_BRIDGE_POLL_WARM=3.0
GH_BRIDGE_POLL_IDLE=5.0
EOF
chmod 600 .env
chmod +x deploy/start_agent.sh

# 1) 前台 3 秒冒烟测试（看到 JumpAgent started 后 Ctrl+C）
python3 jump_agent.py --env-file .env

# 2) 后台常驻运行（二选一）
tmux new -d -s gh-bridge './deploy/start_agent.sh'
# 或无 tmux：
# mkdir -p ~/.gh-jump-bridge && nohup ./deploy/start_agent.sh > ~/.gh-jump-bridge/agent.log 2>&1 &
```

### 第 3 步：本地 Mac 验通与日常使用
```bash
# 1. 验通链路
python3 jumpctl.py ping

# 2. 执行短命令 (<60s)
python3 jumpctl.py exec "hostname && uptime"

# 3. 上传脚本 & 启动后台长任务（断网不中断）
python3 jumpctl.py put ./run.sh /tmp/run.sh --chmod 0755
python3 jumpctl.py job start "bash /tmp/run.sh" --name exp-01 --cwd /tmp

# 4. 查看任务与分层查日志
python3 jumpctl.py job ls
python3 jumpctl.py job status <job_id> --tail 40
python3 jumpctl.py job logs <job_id> --grep "ERROR|Traceback|OOM" -i
python3 jumpctl.py job stop <job_id>

# 5. 下载日志与清理旧资产
python3 jumpctl.py get /tmp/logs ./fetched_logs --exclude "*.safetensors" --exclude "*.bin"
python3 jumpctl.py gc --days 7

# 6. 多机 NPU/GPU 集群（可选：先复制 examples/nodes.example.json 为 nodes.json 并填好 IP）
python3 jumpctl.py npu smi
python3 jumpctl.py npu run "hostname && uptime" --nodes all
```

## 本地测试
```bash
python3 -m unittest discover -s tests -v
```
