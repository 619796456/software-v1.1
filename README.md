# 网络配置智能分析与可视化工具（离线本地版）

本项目是一个**纯本地运行**的网络配置智能分析工具，支持华为、H3C、思科（Cisco）配置与运行状态文本解析，提供异常提示、拓扑可视化（`networkx + matplotlib`）与报告导出。

## 安全特性

- 全部解析在本地完成，不访问网络
- 不执行配置内容，不调用上传文本中的任何命令
- 仅做文本解析、规则匹配、图形绘制与本地文件保存

## 功能概览

- 配置输入：
  - 图形界面粘贴文本
  - 选择上传 `.txt` 文件
- 多厂商解析：华为 / H3C / Cisco（自动识别，无需手选厂商）
- 提取信息：
  - 接口状态（物理管理状态、协议状态、端口信息）
  - BGP / OSPF 邻居状态与 uptime
  - VRRP 主备与优先级
  - 路由统计（总路由、直连、静态、BGP、OSPF）
- 智能分析：自动检测协议异常、链路异常、非标准化配置提示
- 可视化：拓扑图中文标签（节点、接口、IP、邻居状态）
- 报告：导出 TXT + HTML 报告，默认目录可设为桌面

## 安装

```bash
pip install -r requirements.txt
```

## 运行方式

### 1) GUI 模式（推荐，厂商自动识别）

```bash
python main.py --gui
```

若不传任何 CLI 参数，也会默认启动 GUI：

```bash
python main.py
```

### 2) CLI 模式

```bash
python main.py \
  --device-name Station-R1 \
  --config-file sample.txt \
  --output result.json \
  --report-html report.html \
  --report-txt report.txt \
  --vendor auto
```

## 测试

```bash
pytest -q
```

## v1.2 更新说明

- 新增工控网安全基线检查（`analyzer/baseline.py`），结果分三档：通过 / 不通过 / 未检测到（文本中未看到，可能未配置或不在本份文本中，不误报为未配置）。
- 检查项：Telnet 关闭只开 SSH、SSH 版本、SSH 源地址 ACL、SNMP 版本（v1/v2c 及默认 community 告警）、Syslog 日志服务器、操作审计、密码复杂度、密码过期、登录失败锁定、登录超时退出（建议 ≤10 分钟）、三权分立账户（管理员/审计/操作）、默认弱口令账户、NTP 时间同步、登录 Banner。
- 基线结果进入 JSON 输出（`baseline` 字段）、TXT 与 HTML 报告。
- 修复：GUI 重复定义的 `_build_ui`；厂商识别 `system-view` 误判 H3C 及重复判断；配置文件读取兼容 GBK/GB18030 编码。
- 新增 `requirements.txt` 与安装说明。
