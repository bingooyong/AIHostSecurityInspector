# 首次聚合门禁与重试原因

首轮make check在vet阶段达到240s超时，详见results.json/vet.log。进程等待goproxy.cn模块下载；缓存中klauspost/compress1.20.2临时zip仍未完成。此前定向race/vet/lint和MCP旧代码回归已执行，不把本次超时转换为PASS。使用单命令GOPROXY=https://proxy.golang.org预取固定依赖后，在retry-1新目录重跑聚合门禁；不更改go.mod/go.sum或全局代理，不覆盖初次日志。最终是否通过以retry-1真实结果为准。

retry-1通过Go/CLI/Schema/前端静态、单测、构建后，Playwright浏览器安装达到420s超时；原结果仍FAIL。再次直接安装完成129.7MiB下载但在Node26.8.1的Playwright解包阶段停滞。相同已下载archive和Playwright ZIP extractor在现有Node24.14.0临时目录中2.98s解包退出0；小ZIP两版本均通过。因此针对当前组合采用进程级PATH选择已安装Node24重试，不修改项目锁文件或系统Node。

停止的仅为本轮第二次安装进程72268/72339/72438，核对命令后SIGTERM；没有操作其他浏览器/用户进程。Node24安装记录在browser-node24；后续聚合retry-2（如执行）使用同一已安装Node24并保留前两次失败。解包诊断不是浏览器运行验收。

最终结果：browser-node24安装exit0；retry-2全部27门禁PASS，E2E2例真实loopback服务通过。CI随后固定相同Node24.14.0及官方固定SHA的setup-node；最后配置改动的YAML/路径/基线静态检查单独记录final-checks.json，未运行远端CI。没有覆盖results.json/retry-1的失败记录。
