<img src="assets/icon.png" width="96" height="96" alt="">

# Kettu Agent Checkup

A [Kettu](https://github.com/KettuAI/Kettu) plugin. [中文说明](#中文)

Checks every Claude Code and Codex account on this computer (`~/.claude`, `~/.codex` and the ones Kettu made):

- Accounts: needs a new sign-in, fails to start
- Unexpected changes: hooks, MCP servers, plugins and skills added, removed or changed since you last confirmed them
- Dead config: programs or folders that are gone, broken links, unreadable JSON, hooks that keep failing
- Can be trimmed: not used once in 30 days, large but rarely used, the same plugin installed twice
- Writing: fixed rules for CLAUDE.md, AGENTS.md, MEMORY.md and skills

All of this runs on your computer and uses no tokens. The optional deep review asks a model for what rules cannot find: instructions that contradict each other or are ambiguous, and tools that overlap. Before anything is sent, the page lists the files, about how many tokens, and the model. Text that looks like a key is masked first. The model can be wrong, so check what it says.

The plugin changes no config. "Hand to an agent" opens a session that is told to check first and wait for your approval.

Permissions: `process.run` reads config and session logs with `sh`, `find` and `grep`; `workspace.read` sees whether an account needs a sign-in; `sessions.start` hands findings to an agent; `models.ask` is used only for the deep review.

Limits: macOS and Linux only. It checks when you open the page or ask, not in real time. Config inside project folders is not checked. Call counts are approximate.

## Install

In Kettu, open Marketplace and search for "Agent Checkup" (`@junyi/agent-checkup`). To run it from source, clone this repository and add the folder in Marketplace › Add › Folder or file.

## Develop

Run `npm install`, then `npm run setup`, which copies the plugin types and test harness from the Kettu repository (they are not on npm). After that `node --test` runs the tests and `npm run check` checks the types.

## License

[MIT](LICENSE)

## 中文

在 Kettu 的「市场」里搜「Agent 体检」就能安装。

逐个检查 `~/.claude`、`~/.codex` 和 Kettu 里每个 Claude Code、Codex 账号：

- 账号状态：需要重新登录、启动失败
- 意外改动：和上次确认时相比，多了、少了、变了哪些 hook、MCP、插件、Skill
- 失效配置：指向已经不在的程序或文件夹、断掉的链接、读不了的 JSON、还在用却反复失败的 hook
- 可以精简：最近 30 天一次都没用过、占得多用得少、同一个插件装了两份
- 写法：按固定规则看 CLAUDE.md、AGENTS.md、MEMORY.md 和 Skill 里对 agent 不利的写法

以上都在本机完成，不花 token。

分工原则：数得出来、匹配得到的都用规则；只有要读懂意思才能判断的才问 agent。「让 agent 深度审查」只问两件事：说明文件和 Skill 里有没有互相矛盾、有歧义、多余或描述与正文不符的指令；哪些东西功能重复。重复时留哪个，由规则按使用次数定。规则已经报过的不再问。

点「发送并审查」之前，页面会列出要发的文件、大约多少 token、发给哪个模型。看起来像密钥的内容会先遮掉，项目的 MEMORY.md 和使用次数不发。模型没有任何工具，它引用的原文在文件里找不到就不采用；文件改过之后，旧意见也不再显示。模型可以在插件主页选，不选就用 Kettu 的轻量模型。

插件自己不改任何配置。点「交给 agent 处理」会开一个会话，agent 核对后等你同意才动手。

### 权限

- `process.run`：读配置和会话记录。Kettu 的文件接口不开放 agent 存登录信息的地方，所以只能用系统的 `sh`、`find`、`grep`。
- `workspace.read`：看账号是否需要重新登录。
- `sessions.start`：把问题交给 agent。
- `models.ask`：深度审查，只在你点了之后用。

### 限制

- 只支持 macOS 和 Linux。
- 只在打开页面或点「重新体检」时检查，不会实时报警，也不知道是哪个程序改的。
- 不检查项目目录里的配置和说明文件。
- 调用次数是近似值；斜杠命令和子 agent 在续接的会话里可能重复计数。

开发：先 `npm install` 和 `npm run setup`（从 Kettu 仓库取插件类型和测试工具，它们不在 npm 上），再用 `node --test` 跑测试，`npm run check` 检查类型。
