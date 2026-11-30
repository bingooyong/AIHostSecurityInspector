# 前端依赖告警盘点与下一切片

2026-11-30；交付状态：盘点IMPLEMENTED，修复/门禁扩展PLANNED。触发：推送ac6d307后GitHub返回15项开放告警，主会话以只读Dependabot API核对真实清单及当前package-lock。

全部位于frontend/package-lock.json、均为dev依赖：1 critical、3 high、10 medium、1 low。不能因dev或Go扫描0可达就认定无风险。critical为Vitest UI server监听条件下的文件读取/执行公告；本仓测试命令为vitest run，不开启UI，此处只是配置核对，未做漏洞利用、不能声明全面不可达。Vite只在本地测试/开发/preview使用，不将这些工具暴露到生产。

详细API命令/退出/观察时刻/锁版本/修复版本/GHSA链接见docs/05-testing/evidence/dependency-alerts-2026-11-30/open-alerts.json。未升级锁文件、未关闭/忽略告警、未自动合并依赖PR。

| 包 | 当前锁版本 | 告警数 | 最高级别 | 后续输入 |
|---|---|---|---|---|
| @vitest/mocker | 4.0.8 | 2 | medium | 4.1.11、4.1.12 |
| minimatch | 9.0.9（typescript-estree下嵌套；根3.1.5不在本公告范围） | 1 | medium | 11.0.1 |
| vite | 7.2.4 | 10 | high | 7.3.2、7.3.5、7.3.7 |
| vitest | 4.0.8 | 2 | critical | 4.1.0、4.1.11 |

## 下一步有界范围（HOSTSEC-42/34）

1. 逐项核实官方修复版本、维护/许可及依赖兼容，优先检查现有Dependabot PR2/4/5，不能未经审查直接合并。
2. 仅升级必要前端直接/传递开发依赖并更新锁文件，不换框架/升级Node/Go或扩大服务监听。
3. 先形成版本/行为/告警矩阵，补npm供应链验证与明确的失败/例外策略；不可把npm audit网络失败、dev标记或人为忽略清单写为安全通过。
4. 实施代理与独立check；lint/typecheck/unit/build/两条loopback E2E及现有Go/Schema门禁，重新查告警并记录修复前后。新告警消失与利用路径验收分开，不虚构零漏洞。

本文件是后续切片设计输入，不把上述PLANNED写为IMPLEMENTED。当前Collector/MCP/SSH修复的27本地门禁事实保持，但只覆盖其声明范围；生产/主机双架构/43总验收仍未完成。告警盘点的事实应优先于继续资源硬预算这一原暂定顺序，先解决critical/high供应链风险。

盘点复核修正：同一包可有多份锁定版本，不能用root node_modules版本代表嵌套依赖。告警清单现列locked_candidates及affected_lock_entries，以已安装semver逐范围匹配；minimatch实际受影响为typescript-estree下9.0.9，根3.1.5不在本条>=7<11.0.1范围。
