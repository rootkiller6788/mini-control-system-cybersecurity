# Mini Control System Cybersecurity（迷你工控系统网络安全）

**从零开始、零依赖的 C 语言实现**，涵盖工业控制系统（ICS）网络安全的核心概念。每个模块对应顶尖大学课程，将 IEC 62443 标准和 NIST 指南转化为可运行的 C 代码，实现标准与工程的桥接。

## 子模块总览

| 子模块 | 主题 | 参考课程 |
|-----------|--------|-------------|
| [mini-controller-authentication-rbac](mini-controller-authentication-rbac/) | 基于角色的访问控制（RBAC）、多因素认证（MFA/TOTP）、密码策略、凭据管理、会话管理、审计日志 | MIT 6.858, NIST SP 800-82 |
| [mini-defense-in-depth-zones-conduits](mini-defense-in-depth-zones-conduits/) | 纵深防御分析、ICS/OT 安全标准映射、IEC 62443-3-2 风险评估、NIST CSF | CMU 24-677, Purdue ECE 602 |
| [mini-iec62443-industrial-security](mini-iec62443-industrial-security/) | IEC 62443 访问控制（RBAC/ABAC）、安全审计与事件日志、工控密码学原语 | CMU 24-677, MIT 6.858 |
| [mini-incident-response-disaster-recovery](mini-incident-response-disaster-recovery/) | 业务影响分析（BIA）、RTO/RPO 计算、灾难恢复策略、故障转移与恢复、ML 异常检测 | MIT 6.858, NIST SP 800-61 |
| [mini-industrial-firewall-ids-ips](mini-industrial-firewall-ids-ips/) | 状态防火墙、签名入侵检测（IDS）、入侵防御（IPS）、Modbus 深度包检测、包过滤（BPF）、异常检测 | CMU 24-677, Stanford CS155 |
| [mini-network-segmentation-vlan-nat](mini-network-segmentation-vlan-nat/) | Purdue 模型拓扑、VLAN 分段、NAT 边界控制、边界防御策略 | CMU 24-677, Georgia Tech ECE 6550 |
| [mini-secure-remote-access-dmz](mini-secure-remote-access-dmz/) | DMZ 拓扑（PERA）、VPN 隧道（IPsec/IKEv2）、堡垒主机、安全认证、防火墙规则 | CMU 24-677, Georgia Tech ECE 6550 |
| [mini-security-monitoring-siem-soc](mini-security-monitoring-siem-soc/) | SIEM 告警管理、事件关联引擎、事件响应剧本、SOC 运营 | Stanford EE392, Georgia Tech ECE 6550 |

## 设计理念

- **零外部依赖** — 纯 C（C99/C11），仅使用 `libc` 和 `libm`
- **模块自包含** — 每个目录自带 `Makefile`、`include/`、`src/`、`examples/`、`demos/`、`tests/`
- **标准到代码的映射** — 每个模块对齐 IEC 62443、NIST SP 800-82 及 MITRE ATT&CK for ICS
- **实用演示程序** — 认证引擎、防火墙规则匹配器、IDS 签名扫描器、SIEM 关联引擎等

## 构建方式

每个模块相互独立。进入模块目录后运行：

```bash
cd mini-controller-authentication-rbac
make all    # 构建全部
make test   # 运行测试
```

需要 **GCC** 和 **GNU Make**。

## 项目结构

```
mini-control-system-cybersecurity/
├── mini-controller-authentication-rbac/       # RBAC、多因素认证、凭据管理
├── mini-defense-in-depth-zones-conduits/      # 纵深防御、IEC 62443-3-2 风险评估
├── mini-iec62443-industrial-security/         # IEC 62443 访问控制、审计、密码学
├── mini-incident-response-disaster-recovery/  # BIA、RTO/RPO、灾难恢复规划与执行
├── mini-industrial-firewall-ids-ips/          # 防火墙引擎、IDS/IPS、Modbus 深度包检测
├── mini-network-segmentation-vlan-nat/        # Purdue 模型、VLAN、NAT、边界防御
├── mini-secure-remote-access-dmz/             # DMZ 拓扑、VPN、堡垒主机
└── mini-security-monitoring-siem-soc/         # SIEM、事件关联、SOC 剧本
```

## 许可证

MIT
