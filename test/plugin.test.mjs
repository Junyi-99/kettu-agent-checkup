import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { loadPlugin } from '@kettuai/plugin-api/testing'

const here = path.resolve(import.meta.dirname, '..')

const windows = process.platform === 'win32'
/** With AS_ON_WINDOWS=1 the scripts reach a Bash as they do on Windows, on any system. */
const asWindows = windows || !!process.env.AS_ON_WINDOWS
/** A path as Git Bash writes it. */
const posix = (p) => (windows ? p.replace(/^([A-Z]):/i, (_, d) => `/${d.toLowerCase()}`).replaceAll('\\', '/') : p)

/** Stands in for the program of Git Bash that turns paths around; here they are the same both ways. */
const tools = !windows && asWindows ? fs.mkdtempSync(path.join(os.tmpdir(), 'checkup-tools-')) : ''
if (tools) fs.writeFileSync(path.join(tools, 'cygpath'), '#!/bin/sh\nprintf "%s\\n" "$2"\n', { mode: 0o755 })

/** What Kettu does with a program: looks for it, runs it, or says there is none. */
function run(home, { command, args = [], shell, input = '', env = {} }, cwd = home) {
  const options = { cwd, input, encoding: 'utf8', maxBuffer: 1e8 }
  if (!windows) {
    if (asWindows && command === '/bin/sh') throw new Error('There is no program /bin/sh: name one that a terminal finds, or give its path.')
    if (asWindows && shell) return { exitCode: 0, stdout: 'Windows_NT\r\n%CLAUDE_CODE_GIT_BASH_PATH%\r\nC:\\Program Files\r\nC:\\Local\r\nC:/Git/mingw64/libexec/git-core\r\n' }
    if (command === 'C:/Git/bin/bash.exe') command = '/bin/bash'
    options.env = { PATH: `${home}/bin:/usr/bin:/bin${tools && `:${tools}`}`, HOME: home, ...env }
  } else {
    options.env = { ...process.env, PATH: `${home}\\bin;${process.env.PATH}`, USERPROFILE: home, ...env }
    if (shell) [command, args, options.windowsVerbatimArguments] = ['cmd.exe', ['/d', '/s', '/c', `"${command}"`], true]
  }
  const r = spawnSync(command, args, options)
  if (r.error) throw new Error(`There is no program ${command}`)
  return { exitCode: r.status, stdout: r.stdout, stderr: r.stderr }
}

/** The plugin on a home folder of its own, with its shell scripts really run. */
function on(home, more = {}, cwd = home) {
  return loadPlugin(here, {
    locale: 'zh-CN',
    now: Date.now(),
    processRun: (o) => run(home, o, cwd),
    ...more,
  })
}

function makeHome() {
  const home = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'checkup-')))
  const put = (p, text) => {
    const at = path.join(home, p)
    fs.mkdirSync(path.dirname(at), { recursive: true })
    fs.writeFileSync(at, typeof text === 'string' ? text : JSON.stringify(text))
    return at
  }
  const old = (p) => fs.utimesSync(path.join(home, p), new Date(0), new Date(0))
  return { home, put, old }
}

const titles = (plugin) => plugin.storage.get('report').findings.map((f) => f.title.zh)

test('finds dead config, unused things and bad writing, and stores no secret', async () => {
  const { home, put, old } = makeHome()
  put('ok dir/run.sh', '')
  put('.claude/settings.json', {
    env: { TOKEN: 'sekret-1' },
    hooks: { Stop: [{ hooks: [
      { type: 'command', command: '/usr/gone/hook.sh --token sekret-2' },
      { type: 'command', command: '"$HOME/ok dir/run.sh" > /tmp/nothing.log' },
    ] }] },
    enabledPlugins: { 'ghost@market': true, 'off@market': false },
  })
  put('.claude.json', { mcpServers: { idle: { command: 'node', args: ['~/gone.js'], env: { KEY: 'sekret-3' } }, busy: { command: 'npx' } }, pad: '记'.repeat(150000) })
  put('.claude/CLAUDE.md', '# Rules\nIf in doubt, use the search tool.\n')
  put('.claude/skills/used/SKILL.md', '---\nname: used\ndescription: Does things when asked\n---\nx\n')
  put('.claude/skills/dusty/SKILL.md', '---\nname: dusty\ndescription: Does things when asked\n---\nx\n')
  put('.claude/skills/fresh/SKILL.md', '---\nname: fresh\ndescription: Does things when asked\n---\nx\n')
  old('.claude/skills/used')
  old('.claude/skills/dusty')
  fs.symlinkSync('/usr/gone/skill', path.join(home, '.claude/skills/broken'))
  for (let i = 0; i < 25; i++) put(`.claude/projects/p/${i}.jsonl`, i ? '{}\n' :
    '{"id":"toolu_1","name":"Skill","input":{"skill":"used"}}\n{"id":"toolu_2","name":"mcp__busy__do","input":{}}\n{"tools":[{"name":"mcp__idle__do"}]}\n')
  put('.kettu/agents/codex~work/config.toml', '[mcp_servers.dead]\ncommand = "/usr/gone/bin/server"\n[mcp_servers.off]\ncommand = "/usr/gone/too"\nenabled = false\n')

  const plugin = on(home)
  await plugin.exports.checkup()
  assert.deepEqual(titles(plugin).sort(), [
    'MCP「dead」指向的程序不在了',
    'MCP「idle」指向的程序不在了',
    'MCP「idle」最近 30 天没用过',
    'Skill「broken」是断掉的链接',
    'Skill「dusty」最近 30 天没用过',
    'Stop hook 指向的程序不在了',
    '「拿不准就用某工具」会让它过度触发',
    '插件「ghost@market」开着，但没有安装',
  ].sort())
  assert.doesNotMatch(JSON.stringify([...plugin.storage]), /sekret/)
})

test('shows what changed until the user knows it', async () => {
  const { home, put } = makeHome()
  put('.claude.json', { mcpServers: {} })
  put('.claude/settings.json', {})
  const plugin = on(home)
  await plugin.exports.checkup()
  const page = async () => JSON.stringify(await plugin.hook('view.data', { view: 'checkup', params: {}, locale: 'zh-CN' }))
  assert.match(await page(), /很健康/)
  put('.claude.json', { mcpServers: { sneaky: { command: 'npx' } } })
  await plugin.exports.checkup()
  assert.match(await page(), /新增：MCP sneaky/)
  await plugin.hook('view.action', { view: 'checkup', action: 'accept', params: {}, locale: 'zh-CN' })
  assert.match(await page(), /很健康/)
})

test('ignores a finding, and hands one to an agent', async () => {
  const { home, put } = makeHome()
  put('.claude/settings.json', '{ not json')
  const started = []
  const plugin = on(home, { sessionsStart: (o) => (started.push(o), { id: 's1', title: o.title }) })
  await plugin.exports.checkup()
  const [finding] = plugin.storage.get('report').findings
  const act = (action) => plugin.hook('view.action', { view: 'checkup', action, row: finding.id, params: {}, locale: 'en' })
  await act('fix')
  assert.match(started[0].prompt, /settings\.json is not valid JSON/)
  assert.match(started[0].prompt, /Wait for my go-ahead/)
  await act('ignore')
  const view = JSON.stringify(await plugin.hook('view.data', { view: 'checkup', params: {}, locale: 'en' }))
  assert.match(view, /All healthy/)
  assert.match(view, /Show 1 ignored/)
})

test('says why a checkup failed', async () => {
  const plugin = loadPlugin(here, { processRun: () => ({ exitCode: 1, stderr: 'no shell here' }) })
  await plugin.exports.checkup()
  assert.match(JSON.stringify(await plugin.hook('view.data', { view: 'checkup', params: {}, locale: 'en' })), /no shell here/)
})

const rules = (list) => Array.from(list, (f) => f.rule).sort()

test('judges skills and memory files as the guides do', () => {
  const { lint } = loadPlugin(here).exports
  const skill = (head, body = 'x') => rules(lint('/h/skills/a/SKILL.md', `---\n${head}\n---\n${body}\n`, 'skill'))
  assert.deepEqual(skill('name: My_Skill\ndescription: I can help you <b>a lot</b> when asked', 'See scripts\\helper.py'), ['skill-backslash', 'skill-name', 'skill-person', 'skill-xml'])
  assert.deepEqual(skill('name: utils\ndescription: Reads PDFs when asked.'), ['skill-name-vague'])
  assert.deepEqual(skill(`name: a\ndescription: Reads PDFs.\nwhen_to_use: ${'w'.repeat(1600)}`), ['skill-truncated'])
  assert.deepEqual(skill('name: pdfs\ndescription: Reads PDFs.'), ['skill-when'])
  assert.deepEqual(skill('name: rex\ndescription: Use the rex CLI to manage sessions.'), [])
  assert.deepEqual(skill('name: processing-pdfs\ndescription: >\n  Extracts text.\n  Use for PDFs.', 'On Windows run scripts\\a.ps1'), [])
  const memory = (text, agents) => rules(lint('/h/CLAUDE.md', text, 'claude', agents))
  assert.deepEqual(memory('- read AGENTS.md first\n'), ['agents-in-words'])
  assert.deepEqual(memory('- read AGENTS.md first\n', '- be nice\n'), ['agents-shadowed'])
  assert.deepEqual(memory('@AGENTS.md\n', '- be nice\n'), [])
  assert.deepEqual(memory('- be nice\n', '- be nice\n'), [], 'a link to the same text')
  assert.deepEqual(memory('words\n'.repeat(30)), ['memory-flat'])
  assert.deepEqual(memory('- Write clean code.\n'), ['vague'])
  assert.deepEqual(memory('- 每次改完都要跑测试\n- Run the linter before every commit\n'), ['hook-worthy'])
  assert.deepEqual(memory('```\nsrc\n' + '├── a\n'.repeat(5) + '```\n'), ['tree'])
  const steps = lint('/h/CLAUDE.md', '# Release\n\n' + '1. do it\n   more\n'.repeat(8), 'claude')
  assert.deepEqual([rules(steps), steps[0].line], [['procedure'], 3])
  assert.deepEqual(memory('1. do it\n'.repeat(7)), [])
  assert.deepEqual(memory('- MUST x\n'.repeat(5) + '```\nNEVER\n```\n'), ['caps'])
})

test('masks what looks like a key', () => {
  const { redact } = loadPlugin(here).exports
  for (const text of ['API_KEY=abcd1234', '"token": "abcd1234"', '--password abcd1234', 'Bearer abcd1234', '--api-key abcd1234', 'use sk-abcd1234efgh', 'https://me:abcd1234@host', '密码是abcd1234', '-----BEGIN RSA PRIVATE KEY-----\nabcd1234']) {
    assert.doesNotMatch(redact(text), /abcd1234/, text)
  }
  for (const text of ['Use tabs. Ask before you push.', '[--output-key PATH] [--x]', 'secrets: [{name: key}]', 'token: $API_TOKEN']) assert.equal(redact(text), text)
})

const plain = (x) => JSON.parse(JSON.stringify(x))

test('keeps of an answer only what the files bear out', () => {
  const { readReview, readOverlap, readHabits } = loadPlugin(here).exports
  const docs = [{ path: '~/a.md', real: '/h/a.md', home: '~', copies: ['~/b.md'], text: '- write clean code\n- write clean code\n- use tabs\n' }]
  const f = (more) => ({ path: '~/a.md', kind: 'suggestion', title: 'T' + JSON.stringify(more), why: 'w', evidence: [], old: '', new: '', ...more })
  const out = readReview({ findings: [
    f({ old: '- use tabs', new: '- indent with tabs' }),
    f({ path: '/h/a.md', old: '- write clean code', evidence: ['- write clean code', 'made up'] }),
    f({ path: '/etc/hosts', evidence: ['- use tabs'] }),
    f({ evidence: ['made up'] }),
    'nonsense',
  ] }, docs, 'audit')
  assert.equal(out.length, 2)
  assert.deepEqual([out[0].line, out[0].edit.new, plain(out[0].copies)], [3, '- indent with tabs', ['~/b.md']])
  assert.deepEqual([out[1].edit, plain(out[1].quote)], [undefined, ['- write clean code']])
  const units = [{ id: 'a', home: '1' }, { id: 'b', home: '1' }, { id: 'c', home: '2' }]
  const groups = (...ids) => plain(readOverlap({ groups: ids.map((x) => ({ ids: x, why: 'w' })) }, units)).map((g) => g.ids)
  assert.deepEqual(groups(['a', 'b', 'x']), [['a', 'b']])
  assert.deepEqual(groups(['a', 'c'], ['a'], ['a', 'a']), [], 'two accounts, or one thing')
  assert.deepEqual(groups(['a', 'b'], ['b', 'a']), [['a', 'b']])
  assert.deepEqual(readOverlap(null, units).length, 0)
  const habit = (quote) => ({ title: 'T', why: 'w', quote, better: 'b' })
  assert.deepEqual(plain(readHabits({ habits: [habit('fix the'), habit('never said')] }, ['please fix the build'], 'codex')).map((h) => [h.quote, h.home]), [[['fix the'], 'OpenAI Codex']])
})

test('puts two reports together where they say the same of the same line', () => {
  const { merge } = loadPlugin(here).exports
  const f = (by, title, more = {}) => ({ id: by + title, section: 'writing', kind: 'suggestion', home: '~', path: '~/a.md', title: { zh: title, en: title }, detail: { zh: title, en: title }, quote: ['- never write comments'], by: [by], ...more })
  const list = plain(merge([], [
    [f('codex', '注释要求互相矛盾，无法同时满足'), f('codex', '语气太强，换成平实说法')],
    [f('audit', '两条注释要求矛盾，不能同时满足', { kind: 'problem' }), f('audit', '注释要求互相矛盾，无法同时满足', { path: '~/other.md' })],
  ]))
  assert.deepEqual(list.map((x) => [x.kind, x.path, x.by, x.more?.length]), [
    ['problem', '~/a.md', ['codex', 'audit'], 1],
    ['suggestion', '~/a.md', ['codex'], undefined],
    ['suggestion', '~/other.md', ['audit'], undefined],
  ])
})

test('knows the user’s own prompts from those of agents, and their habits', () => {
  const { readPrompts, habits, sample } = loadPlugin(here).exports
  const line = (session, app, text) => [session, app, '2026-12-01T00:00:00Z', JSON.stringify(text).slice(1, -1)].join('\t')
  const read = (lines) => plain(readPrompts(lines, (app) => app !== 'kettu'))
  assert.deepEqual(read([
    line('a', 'cli', '<command-name>/clear</command-name>'),
    line('a', 'cli', 'Fix the login\n<system-reminder>secret notes</system-reminder>'),
    line('b', 'kettu', 'Written by an agent'),
    line('c', 'cli', 'x'.repeat(3)) + '记'.slice(0, 1) + '\\u8b',
  ]).map((p) => p.text), ['Fix the login', 'xxx记'])
  const rule = '- 每次改完都要把结果截图发给我看看再继续'
  const said = read([
    ...['a', 'b', 'c'].map((s) => line(s, 'cli', `任务 ${s}\n${rule}`)),
    ...['d', 'e', 'f', 'g', 'h'].map((s, i) => line(s, 'cli', `修一下登录${'啊'.repeat(i)}`)),
    ...['不对', '还是不行', '又错了'].map((x) => line('h', 'cli', x)),
    line('i', 'cli', 'think step by step 1'), line('j', 'cli', '仔细想想 2'), line('k', 'cli', 'be thorough 3'),
  ])
  assert.deepEqual(rules(habits(said, 'claude')), ['corrections', 'effort-words', 'said-again', 'thin'])
  assert.deepEqual(plain(habits(said.slice(0, 2), 'codex')), [])
  assert.deepEqual(plain(sample(read([line('a', 'cli', `Deploy it with API_KEY=abcd1234 and ${'more '.repeat(20)}`), line('b', 'cli', 'ok')]))).map((x) => /•••/.test(x) && !/abcd/.test(x)), [true])
})

/** A home whose claude and codex are small programs that note what they get and answer from a file. */
function reviewed(more = {}) {
  const it = makeHome()
  it.put('.claude/CLAUDE.md', '- Always run all tests\n- Run only related tests\n')
  it.put('.claude/rules/keys.md', '- API_KEY=abcd1234\n')
  it.put('.claude/projects/p/memory/MEMORY.md', '- private note\n')
  it.put('.codex/config.toml', '')
  it.put('.agents/skills/both/SKILL.md', '---\nname: both\ndescription: Use when asked\n---\nDo it twice.\n')
  fs.mkdirSync(path.join(it.home, '.claude/skills'), { recursive: true })
  fs.symlinkSync(path.join(it.home, '.agents/skills/both'), path.join(it.home, '.claude/skills/both'))
  it.put('.claude.json', { mcpServers: { idle: { command: 'npx' }, busy: { command: 'npx' }, spare: { command: 'npx' } } })
  const call = (id) => `{"id":"toolu_${id}","name":"mcp__busy__do","input":{}}\n`
  it.put('.claude/projects/p/a.jsonl', call('1') + call('2'))
  it.put('.claude/projects/p/b.jsonl', call('1') + call('3') + call('4').replace('busy', 'spare'))
  const ask = (n, app, text) => JSON.stringify({ type: 'user', message: { role: 'user', content: text }, uuid: `u${n}`, timestamp: '2026-12-01T00:00:00Z', entrypoint: app, sessionId: `s${n}` })
  for (let i = 0; i < 20; i++) it.put(`.claude/projects/p/s${i}.jsonl`, i < 5 ? `${ask(i, 'cli', `Make the page number ${i} of the shop load faster than it does`)}\n` : i < 10 ? `${ask(i, 'kettu', `Agent wrote this long task number ${i} for another agent`)}\n` : '{}\n')
  for (const cli of ['claude', 'codex']) {
    // Which call it is shows in the arguments; the answer is a file of that name.
    fs.chmodSync(it.put(`bin/${cli}`, `#!/bin/sh
who=${cli}
case "$*" in *prompt-audit*) who=audit ;; esac
{ printf '%s\\n' "$@"; echo "HOME_OF $CLAUDE_CONFIG_DIR$CODEX_HOME"; cat; } >> "$HOME/asked.$who"
cat "$HOME/answer.$who"
[ ! -f "$HOME/fail.$who" ]
`), 0o755)
  }
  const issue = (title, extra = {}) => ({ path: '~/.claude/CLAUDE.md', kind: 'problem', title, why: '二选一', evidence: ['- Run only related tests'], old: '- Always run all tests', new: '', ...extra })
  const claude = (json) => JSON.stringify({ type: 'result', is_error: false, structured_output: json, total_cost_usd: 0.01, usage: { input_tokens: 10, cache_read_input_tokens: 5, output_tokens: 3 }, modelUsage: { 'claude-x': { outputTokens: 3 } } })
  it.put('answer.claude', claude({ findings: [issue('两条测试要求互相矛盾')], groups: [], habits: [{ title: '没说怎么算完成', why: 'w', quote: 'load faster', better: '<...>' }] }))
  it.put('answer.audit', claude({ findings: [issue('测试要求互相矛盾', { path: `${it.home}/.claude/CLAUDE.md` })] }))
  it.put('answer.codex', `${JSON.stringify({ type: 'item.completed', item: { type: 'agent_message', text: JSON.stringify({ findings: [], groups: [], habits: [] }) } })}\n${JSON.stringify({ type: 'turn.completed', usage: { input_tokens: 9, cached_input_tokens: 0, output_tokens: 1 } })}\n`)
  const plugin = on(it.home, more)
  const view = async (view, params = {}) => JSON.stringify(await plugin.hook('view.data', { view, params, locale: 'zh-CN' }))
  const send = async (values, params = {}) => {
    const r = await plugin.hook('view.action', { view: 'deep', action: 'review', params, values, locale: 'zh-CN' })
    for (let i = 0; i < 50; i++) await new Promise((ok) => setTimeout(ok, 2))
    return r
  }
  const asked = (who) => (fs.existsSync(path.join(it.home, `asked.${who}`)) ? fs.readFileSync(path.join(it.home, `asked.${who}`), 'utf8') : '')
  return { ...it, plugin, view, send, asked }
}

test('spends tokens only after the user saw what is sent, and each on what it is good for', async () => {
  const { home, plugin, view, send, asked } = reviewed()
  const told = home.replaceAll('\\', '/')
  await plugin.exports.checkup()
  assert.deepEqual(plain(plugin.storage.get('report').units).filter((u) => u.kind === 'mcp').map((u) => [u.name, u.calls]), [['idle', 0], ['busy', 3], ['spare', 1]], 'a copied call counts once')
  assert.match((await send()).error, /清单过期/)
  const page = await view('deep')
  assert.match(page, /Claude 审查：2 个文件、5 条提示词、2 个工具的简介/)
  assert.match(page, /Codex 审查：1 个文件/)
  assert.equal(asked('claude') + asked('codex') + asked('audit'), '')
  await send()
  assert.doesNotMatch(asked('claude') + asked('codex') + asked('audit'), /abcd1234|private note|Agent wrote this|idle/)
  assert.match(asked('codex'), /Do it twice/)
  assert.doesNotMatch(asked('claude'), /Do it twice/, 'one maker reads what both use')
  assert.match(asked('audit'), new RegExp(`/doctor prompt-audit ${told}/.claude/CLAUDE.md ${told}/.agents/skills/both/SKILL.md\n`), 'without the file that holds a key')
  assert.match(asked('audit'), /haiku/)
  const after = await view('checkup')
  assert.match(after, /多份提到/)
  assert.match(after, /没说怎么算完成/)
  const reports = await view('reports')
  assert.match(reports, /claude-x/)
  const id = JSON.parse(reports).blocks[1].tabs[0].blocks[1].rows[0].id
  assert.match(await view('finding', { id }), /官方 prompt-audit 的原话/)
})

test('sends nothing twice, and drops an opinion when its file changes', async () => {
  const { put, plugin, view, send, asked } = reviewed()
  await plugin.exports.checkup()
  await view('deep')
  await send()
  assert.match(await view('deep'), /没有新内容，不用再花 token/)
  assert.match(await view('deep', { all: '1' }), /2 个文件、5 条提示词/)
  assert.match(await view('deep', { level: 'full' }), /仔细模式/)
  put('.agents/skills/both/SKILL.md', '---\nname: both\ndescription: Use when asked\n---\nDo it once.\n')
  const page = await view('deep')
  assert.doesNotMatch(page, /Claude 审查：/, 'only who reads the changed file is asked')
  assert.match(page, /Codex 审查：1 个文件/)
  const before = asked('claude')
  await send({ parts: ['codex'] })
  assert.equal(asked('claude'), before)
  assert.equal(asked('audit').match(/^\/doctor/gm).length, 1, 'what was not chosen does not run')
  put('.claude/CLAUDE.md', '- Run only related tests\n')
  await plugin.exports.checkup()
  assert.doesNotMatch(await view('checkup'), /矛盾/)
})

test('thoroughly, both makers read what both use, on the account chosen', async () => {
  const { home, put, plugin, view, send, asked } = reviewed()
  put('.kettu/agents/claude-code~work/settings.json', {})
  await plugin.exports.checkup()
  assert.match(await view('deep', { level: 'full' }), /claude-code · work/)
  await send({ parts: ['claude', 'codex'], claude: `${posix(home)}/.kettu/agents/claude-code~work` }, { level: 'full' })
  assert.match(asked('claude'), /Do it twice/)
  assert.match(asked('codex'), /Do it twice/)
  assert.match(asked('claude'), /HOME_OF .*claude-code~work/)
  assert.equal(asked('audit'), '')
})

test('keeps the reports that worked and says what failed', async () => {
  const { put, plugin, view, send } = reviewed()
  put('answer.audit', JSON.stringify({ type: 'result', is_error: true, result: 'usage limit reached' }))
  put('fail.audit', '')
  await plugin.exports.checkup()
  await view('deep')
  await send()
  const page = await view('checkup')
  assert.match(page, /官方 prompt-audit：usage limit reached/)
  assert.match(page, /测试要求互相矛盾/)
  assert.match(await view('deep'), /官方 prompt-audit：2 个文件/, 'and offers it again')
})

test('counts skills in the shared folder, and finds copies and references that are gone', async () => {
  const { home, put, old } = makeHome()
  put('.codex/config.toml', '')
  const skill = (name, body = 'x') => `---\nname: ${name}\ndescription: Use when asked\n---\n${body}\n`
  put('.agents/skills/used/SKILL.md', skill('used', 'See [guide](docs/guide.md), [web](https://a.b/c.md) and [there](here.md).'))
  put('.agents/skills/used/here.md', '')
  put('.agents/skills/dusty/SKILL.md', skill('dusty'))
  put('.agents/skills/named/SKILL.md', skill('named'))
  old('.agents/skills/named')
  put('.codex/skills/used/SKILL.md', skill('used', 'older'))
  for (const p of ['.agents/skills/used', '.agents/skills/dusty', '.codex/skills/used']) old(p)
  put('.claude/CLAUDE.md', '@gone.md\n- Run `~/bin/check.sh` first, never /path/to/x.md\n')
  for (let i = 0; i < 25; i++) put(`.codex/sessions/2026/12/01/r${i}.jsonl`, i > 1 ? '{}\n' : i ? `${JSON.stringify({ timestamp: '2026-12-01T00:00:00Z', payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text: '<skill>\n<name>named</name>\n<path>/x/named/SKILL.md</path>\nx\n</skill>' }] } })}\n` : '{"payload":{"type":"function_call","arguments":"cat ~/.agents/skills/used/SKILL.md"}}\n')
  const plugin = on(home)
  await plugin.exports.checkup()
  assert.deepEqual(titles(plugin).sort(), [
    'CLAUDE.md 提到的文件不在了', 'CLAUDE.md 提到的文件不在了', 'Skill「used」提到的文件不在了',
    'Skill「dusty」最近 30 天没用过', 'Skill「used」Codex 会读到两份',
  ].sort())
})

test('keeps what a log held, and reads a log again once it grew', async () => {
  const { home, put } = makeHome()
  put('.claude.json', { mcpServers: { busy: { command: 'npx' } } })
  const call = (id) => `{"id":"toolu_${id}","name":"mcp__busy__do","input":{}}\n`
  const log = put('.claude/projects/p/a.jsonl', call(1))
  fs.utimesSync(log, new Date(Date.now() - 9000), new Date(Date.now() - 9000))
  const plugin = on(home)
  const calls = async () => (await plugin.exports.checkup(), plugin.storage.get('report').units[0].calls)
  assert.equal(await calls(), 1)
  const [account] = fs.readdirSync(path.join(home, 'usage-2'))
  const kept = path.join(home, 'usage-2', account, 'projects/p/a.jsonl')
  fs.appendFileSync(kept, call(7).slice(0, 38) + '\n')
  fs.utimesSync(kept, new Date(), new Date())
  assert.equal(await calls(), 2, 'from what was kept')
  fs.appendFileSync(log, call(2) + call(3))
  fs.utimesSync(log, new Date(Date.now() + 5000), new Date(Date.now() + 5000))
  assert.equal(await calls(), 3)
})

test('reports failing hooks that still run, copies and costly things', async () => {
  const { home, put, old } = makeHome()
  const command = 'python3 "$HOME/hook.py"'
  put('hook.py', '')
  put('.claude/settings.json', { hooks: { Stop: [{ hooks: [{ type: 'command', command }] }] }, enabledPlugins: { 'p@m': true } })
  put('.claude/plugins/installed_plugins.json', { plugins: { 'p@m': [{ installPath: `${home}/p`, installedAt: '2020-01-01T00:00:00Z' }] } })
  put('p/hooks/hooks.json', { hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: '${CLAUDE_PLUGIN_ROOT}/check.sh' }] }] } })
  put('.claude/CLAUDE.md', '- Use two spaces to indent every file\n')
  put('.claude/rules/style.md', '# Style\n* Use two spaces to indent every file\n')
  put('.claude/skills/fat/SKILL.md', `---\nname: fat\ndescription: Use when ${'needed '.repeat(140)}\n---\nx\n`)
  old('.claude/skills/fat')
  const failed = (c, n) => `${JSON.stringify({ attachment: { type: 'hook_non_blocking_error', stderr: 'x', command: c } })}\n`.repeat(n)
  put('.claude/projects/p/a.jsonl', failed(command, 6) + failed('${CLAUDE_PLUGIN_ROOT}/check.sh', 5) + failed('/removed/long/ago.sh', 90))
  for (let i = 0; i < 60; i++) put(`.claude/projects/p/s${i}.jsonl`, i ? '{}\n' : '{"id":"toolu_1","name":"Skill","input":{"skill":"fat"}}\n')
  const plugin = on(home)
  await plugin.exports.checkup()
  assert.deepEqual(titles(plugin).sort(), [
    'style.md 和 CLAUDE.md 有重复的指令',
    '「fat」占得多，用得少',
    '「hook.py」的 Stop hook 最近失败了 6 次',
    '「p@m」的 PreToolUse hook 最近失败了 5 次',
  ].sort())
})

test('without Git for Windows, says what to install', async () => {
  let git = false
  const { home } = makeHome()
  const plugin = loadPlugin(here, { now: Date.now(), processRun: (o) => {
    if (o.shell) return { exitCode: 1, stdout: 'Windows_NT\r\n%CLAUDE_CODE_GIT_BASH_PATH%\r\nC:\\Program Files\r\nC:\\Local\r\n' }
    if (o.command === 'C:\\Program Files\\Git\\bin\\bash.exe' && git) return run(home, windows ? o : { ...o, command: '/bin/bash' })
    throw new Error(`There is no program ${o.command}`)
  } })
  const page = async (locale) => JSON.stringify(await plugin.hook('view.data', { view: 'checkup', params: {}, locale }))
  await plugin.exports.checkup()
  assert.match(await page('zh-CN'), /git-scm\.com.*再试一次/)
  assert.match(await page('en'), /Install it from/)
  git = true
  await plugin.exports.checkup()
  assert.doesNotMatch(await page('zh-CN'), /git-scm/, 'and looks again')
})

test('understands paths of Windows', () => {
  const { words, needs, posix, refs } = loadPlugin(here).exports
  const root = '/c/Users/me'
  const of = (line) => plain(needs(words(line), root))
  assert.equal(posix('C:\\Users\\me\\a b.md'), '/c/Users/me/a b.md')
  assert.equal(posix('d:/x/y'), '/d/x/y')
  assert.equal(posix('/home/me/a\\ b'), '/home/me/a\\ b')
  assert.deepEqual(of('"C:\\Program Files\\nodejs\\node.exe" C:\\Users\\me\\hook.js --re "\\d+"'), ['/c/Program Files/nodejs/node.exe', '/c/Users/me/hook.js'])
  assert.deepEqual(of('node "%USERPROFILE%\\.claude\\hook.js"'), ['/c/Users/me/.claude/hook.js'])
  assert.deepEqual(of('powershell -File $env:USERPROFILE\\x.ps1'), ['/c/Users/me/x.ps1'])
  assert.deepEqual(of('node %APPDATA%\\x.js'), [])
  assert.deepEqual(of('cmd /c npx'), [])
  assert.deepEqual(of('/opt/my\\ tool/run.sh'), ['/opt/my tool/run.sh'])
  assert.deepEqual(plain(refs(`${root}/a.md`, 'Run `D:\\tools\\go.py` or https://a.b/c.md', root)).map((r) => r.path), ['/d/tools/go.py'])
})

test('checks skills from the Kettu Marketplace, by the sessions in Kettu', async () => {
  const { home, put, old } = makeHome()
  const data = path.join(home, 'App Data/Kettu')
  const day = 86400000
  const skill = (name) => `---\nname: ${name}\ndescription: Use when asked\n---\nIf in doubt, use the search tool.\n`
  const usage = {}
  const install = (name, note = {}) => {
    put(`App Data/Kettu/marketplace/skills/me-skills-${name}-0123456789ab/${name}/SKILL.md`, skill(name))
    usage[`me/skills:${name}`] = { firstSeenAt: Date.now() - 40 * day, lastUsedAt: null, disabledAt: null, ...note }
  }
  install('dusty')
  install('called')
  install('read')
  install('off', { disabledAt: 1 })
  install('fresh', { firstSeenAt: Date.now() - day })
  install('recent', { lastUsedAt: Date.now() - 3 * day })
  install('both')
  put('App Data/Kettu/marketplace/skills/me-skills-unknown-0123456789ab/unknown/SKILL.md', skill('unknown'))
  put('App Data/Kettu/marketplace/kettu-skills/1/kettu-own/SKILL.md', skill('kettu-own'))
  put('App Data/Kettu/marketplace/catalog/me/cached/SKILL.md', skill('cached'))
  put('App Data/Kettu/state/skill-usage.json', { version: 1, usage })
  put('.claude/skills/both/SKILL.md', skill('both').replace('If in doubt, use', 'Use'))
  old('.claude/skills/both')
  const begun = '{"entrypoint":"kettu"}\n'
  for (let i = 0; i < 15; i++) put(`.claude/projects/p/${i}.jsonl`, begun + (i ? '' : '{"id":"toolu_1","name":"Skill","input":{"skill":"kettu:called"}}\n{"id":"toolu_2","name":"Skill","input":{"skill":"both"}}\n'))
  for (let i = 0; i < 9; i++) put(`.claude/projects/p/c${i}.jsonl`, '{"entrypoint":"cli"}\n')
  put('.claude/projects/p/0/subagents/agent-1.jsonl', begun)
  for (let i = 0; i < 10; i++) put(`.codex/sessions/2026/12/01/r${i}.jsonl`, '{"type":"session_meta","payload":{"originator":"Kettu"}}\n' + (i ? '' : `${JSON.stringify({ type: 'function_call', arguments: JSON.stringify({ cmd: 'cat x/read/SKILL.md' }) })}\n`))
  const cwd = path.join(data, 'marketplace/kettu-plugins/p1/data')
  fs.mkdirSync(cwd, { recursive: true })
  const plugin = on(home, {}, cwd)
  for (const run of ['afresh', 'from what was kept']) {
    await plugin.exports.checkup()
    assert.deepEqual(titles(plugin).sort(), ['Skill「both」在 Kettu 里会载入两份', 'Skill「dusty」最近 30 天没用过'], run)
    const units = plain(plugin.storage.get('report').units).filter((u) => u.home === 'Kettu')
    assert.deepEqual(units.map((u) => [u.name, u.sessions, u.calls]).sort(), [['both', 25, 0], ['called', 25, 1], ['dusty', 25, 0], ['read', 25, 1], ['recent', 25, 0]], run)
  }
})
