# HOSTSEC-14 设计

范围：严格known_hosts、专用账号、固定部署二进制与参数，禁止任意exec。依赖边界见 docs/implementation/task-dag.json 和对应 docs/03-sdd/。

输出文件：backend/internal/transport/ssh/。

安全重点：SSH远端本质命令字符串需封闭常量构造。本任务已有SSH合成/单环境实现证据；后续区域/企业能力仍按设计契约，不以此声称完成。当前失败证据修订按SSH-FAILURE-CAPTURE-PLAN与ADR-010执行。优先使用同一领域应用服务，错误显式分类，缺证据 UNKNOWN，默认只读。回滚只移除本任务新增代码/配置，保留历史证据。
