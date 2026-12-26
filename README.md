# Agent Checkup

[中文](README.zh-CN.md)

**Burning through tokens while your agent listens less and less? Often the cause is your own setup and prompts.**

Claude Code and Codex collect baggage you never see:

- Skills and MCP servers you forgot about still take up context, and tokens, in every session
- CLAUDE.md and AGENTS.md grow until they contradict themselves, and the agent has to guess
- A hook broke long ago. It fails every time and slows each session, and nothing tells you
- You type the same instruction in every session, or leave out what you want and go back and forth

Agent Checkup finds these one by one and tells you which file, why, and what to change.

## Quick checkup: no tokens

Runs on your computer. The first run reads 30 days of session logs, about a minute; after that only what changed, about 10 seconds.

- **Save tokens:** skills, plugins and MCP servers not used in 30 days, large skills you rarely use, plugins installed twice, repeated instructions
- **Fewer failures:** config that points to programs or files that are gone, broken links, hooks that keep failing, accounts that need a new sign-in
- **Better followed:** instruction files that are too long, vague or full of shouting, skills that do not say when to use them
- **Less rework:** the same instruction typed again and again, tasks of a few vague words, repeated corrections in one session
- **No surprises:** hooks, MCP servers, plugins and skills that changed without you knowing

It covers `~/.claude`, `~/.codex`, `~/.agents/skills`, the Claude Code and Codex accounts you added in Kettu, and skills installed from the Kettu Marketplace.

## Deep checkup: Claude and Codex take a look

Some problems take understanding, such as two instructions that contradict each other. This runs only when you start it, on your own accounts, with up to three reports:

- **Claude review:** Claude's instruction files and your prompts to it, by the official Claude Code guide
- **Codex review:** Codex's instruction files, your prompts to it and skills both use, by the official OpenAI guide
- **Official prompt-audit:** Claude Code's own `/doctor prompt-audit`, which needs version 2.1.283 or later

The reports are merged on your computer. What more than one of them found is marked, so you can start there. Advice on prompts quotes your own words and shows a rewrite.

The checkup is careful with tokens too:

- What a rule can settle is not asked, and the same content is sent once
- A file is sent again only after it changed, and a prompt not at all, unless you choose "Review everything again"
- The official audit loads a guide of about 90,000 tokens each run, so by default it uses the inexpensive Haiku and takes all files at once. In tests, 6 files cost $0.01 to $0.07 at API prices
- You see what will be sent and about how many tokens before it starts, and what it really used afterwards

"Be thorough" looks closer, at a much higher cost.

## Your data

- Nothing from the quick checkup leaves this computer.
- The deep checkup sends only to your own Claude Code and Codex. What looks like a key is masked first; files that hold such text are kept from the official audit, which reads files as they are.
- Only prompts you typed are looked at; those from agents, bots and scripts are left out as far as they can be told apart. At most 8 for each maker, 400 characters each.
- The plugin keeps findings with short masked quotes, a record of what was reviewed, and a cache of tool calls.
- It never changes your config itself. "Hand to an agent" opens a session that is told to check first and wait for your approval.

## Permissions

- **Run programs** (`process.run`): reads config and session logs with `sh`, `find` and `grep` (from Git Bash on Windows), and runs `claude` and `codex` for the deep checkup
- **See what is in Kettu** (`workspace.read`): whether an account needs a sign-in
- **See sessions** (`sessions.summary`): which sessions you started, not what was said in them
- **Start sessions** (`sessions.start`): hands findings to an agent

## Limits

- On Windows it needs [Git for Windows](https://git-scm.com/downloads/win), whose Git Bash it reads config and logs with. Config inside WSL is not checked.
- It does not check config inside projects and does not watch in real time.
- Of skills installed from the Kettu Marketplace it checks use, cost and copies, not how they are written. Kettu’s own skills and the cache of the Marketplace are left out.
- Usage counts are approximate. Models can be wrong and do not find the same things every time, so check before you act.

## Thanks

Thanks to @zuoliangyu for reading the source closely and telling us, more than once, what was missing. These parts of 0.5.0 came from that feedback: Windows support, checking skills installed from the Kettu Marketplace, counting skills that are called by name in Codex, and the reminder that a rarely used skill may be worth keeping.

## Develop

The source is on [GitHub](https://github.com/Junyi-99/kettu-agent-checkup), under the [MIT](LICENSE) license. Run `npm install` and `npm run setup`, then `node --test` for the tests and `npm run check` for the types.
