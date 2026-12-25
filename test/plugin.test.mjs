import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { loadPlugin } from '@kettuai/plugin-api/testing'

const here = path.resolve(import.meta.dirname, '..')

/** The plugin on a home folder of its own, with its shell scripts really run. */
function on(home, more = {}) {
  return loadPlugin(here, {
    locale: 'zh-CN',
    now: Date.now(),
    processRun: ({ command, args }) => {
      const r = spawnSync(command, args, { env: { PATH: process.env.PATH, HOME: home }, encoding: 'utf8', maxBuffer: 1e8 })
      return { exitCode: r.status, stdout: r.stdout, stderr: r.stderr }
    },
    ...more,
  })
}

function makeHome() {
  const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'checkup-')))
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
      { type: 'command', command: '/gone/hook.sh --token sekret-2' },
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
  fs.symlinkSync('/gone/skill', path.join(home, '.claude/skills/broken'))
  for (let i = 0; i < 25; i++) put(`.claude/projects/p/${i}.jsonl`, i ? '{}\n' :
    '{"id":"toolu_1","name":"Skill","input":{"skill":"used"}}\n{"id":"toolu_2","name":"mcp__busy__do","input":{}}\n{"tools":[{"name":"mcp__idle__do"}]}\n')
  put('.kettu/agents/codex~work/config.toml', '[mcp_servers.dead]\ncommand = "/gone/bin/server"\n[mcp_servers.off]\ncommand = "/gone/too"\nenabled = false\n')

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
  for (const text of ['API_KEY=abcd1234', '"token": "abcd1234"', '--password abcd1234', 'Bearer abcd1234', 'use sk-abcd1234efgh', 'https://me:abcd1234@host', '密码是abcd1234', '-----BEGIN RSA PRIVATE KEY-----\nabcd1234']) {
    assert.doesNotMatch(redact(text), /abcd1234/, text)
  }
  assert.equal(redact('Use tabs. Ask before you push.'), 'Use tabs. Ask before you push.')
})

test('keeps of an answer only what the files bear out', () => {
  const { readReview, readOverlap } = loadPlugin(here).exports
  const docs = [{ path: '~/a.md', home: '~', text: '- write clean code\n- write clean code\n- use tabs\n' }]
  const f = (more) => ({ path: '~/a.md', kind: 'suggestion', title: 'T' + JSON.stringify(more), why: 'w', evidence: [], old: '', new: '', ...more })
  const out = readReview({ findings: [
    f({ old: '- use tabs', new: '- indent with tabs' }),
    f({ old: '- write clean code', evidence: ['- write clean code', 'made up'] }),
    f({ path: '/etc/hosts', evidence: ['- use tabs'] }),
    f({ evidence: ['made up'] }),
    'nonsense',
  ] }, docs, 'm')
  assert.equal(out.length, 2)
  assert.deepEqual([out[0].line, out[0].edit.new], [3, '- indent with tabs'])
  assert.deepEqual([out[1].edit, [...out[1].quote]], [undefined, ['- write clean code']])
  const units = [{ id: 'a', home: '1' }, { id: 'b', home: '1' }, { id: 'c', home: '2' }]
  const groups = (...ids) => JSON.parse(JSON.stringify(readOverlap({ groups: ids.map((x) => ({ ids: x, why: 'w' })) }, units))).map((g) => g.ids)
  assert.deepEqual(groups(['a', 'b', 'x']), [['a', 'b']])
  assert.deepEqual(groups(['a', 'c'], ['a'], ['a', 'a']), [], 'two accounts, or one thing')
  assert.deepEqual(groups(['a', 'b'], ['b', 'a']), [['a', 'b']])
  assert.deepEqual(readOverlap(null, units).length, 0)
})

function reviewed(more = {}) {
  const it = makeHome()
  it.put('.claude/CLAUDE.md', '- Always run all tests\n- Run only related tests\n- API_KEY=abcd1234\n')
  it.put('.claude/projects/p/memory/MEMORY.md', '- private note\n')
  it.put('.claude.json', { mcpServers: { idle: { command: 'npx' }, busy: { command: 'npx' }, spare: { command: 'npx' } } })
  const call = (id) => `{"id":"toolu_${id}","name":"mcp__busy__do","input":{}}\n`
  it.put('.claude/projects/p/a.jsonl', call('1') + call('2'))
  it.put('.claude/projects/p/b.jsonl', call('1') + call('3') + call('4').replace('busy', 'spare'))
  for (let i = 0; i < 20; i++) it.put(`.claude/projects/p/s${i}.jsonl`, '{}\n')
  const plugin = on(it.home, {
    modelsAsk: ({ prompt }) => {
      if (prompt.includes('<files>')) {
        return JSON.stringify({ findings: [{ path: '~/.claude/CLAUDE.md', kind: 'problem', title: '测试要求矛盾', why: '二选一', evidence: ['- Run only related tests'], old: '- Always run all tests', new: '' }] })
      }
      const data = JSON.parse(prompt.match(/<data>\n(.*)\n<\/data>/s)[1])
return JSON.stringify({ groups: [{ ids: data.map((d) => d.id), why: '都能做同一件事。' }] })
    },
    ...more,
  })
  const view = async (view) => JSON.stringify(await plugin.hook('view.data', { view, params: {}, locale: 'zh-CN' }))
  const send = async () => {
    await plugin.hook('view.action', { view: 'deep', action: 'review', params: {}, locale: 'zh-CN' })
    for (let i = 0; i < 50; i++) await new Promise((r) => setTimeout(r, 2))
  }
  return { ...it, plugin, view, send }
}

test('asks a model only after the user saw what is sent, and shows its opinion until the file changes', async () => {
  const { put, plugin, view, send } = reviewed()
  await plugin.exports.checkup()
  assert.deepEqual([...plugin.storage.get('report').units].map((u) => [u.name, u.calls]), [['idle', 0], ['busy', 3], ['spare', 1]], 'a copied call counts once')
  await view('checkup')
  const page = await view('deep')
  assert.match(page, /CLAUDE\.md/)
  assert.equal(plugin.questions.length, 0)
  await send()
  assert.equal(plugin.questions.length, 2)
  assert.doesNotMatch(JSON.stringify(plugin.questions), /abcd1234|private note/)
  const after = await view('checkup')
  assert.match(after, /测试要求矛盾/)
  assert.match(after, /「busy」和「spare」功能重复/)
  const overlap = plugin.questions.find((q) => q.prompt.includes('<data>')).prompt
  assert.doesNotMatch(overlap, /idle|"calls"/, 'what a rule settled, and figures, are not asked')
  const row = JSON.parse(after).blocks.flatMap((b) => b.blocks ?? []).flatMap((b) => b.rows ?? []).find((r) => /功能重复/.test(r.title))
  const detail = JSON.stringify(await plugin.hook('view.data', { view: 'finding', params: { id: row.id }, locale: 'zh-CN' }))
  assert.match(detail, /建议留「busy」/, 'the figures decide which to keep')
  put('.claude/CLAUDE.md', '- Run only related tests\n')
  await plugin.exports.checkup()
  assert.doesNotMatch(await view('checkup'), /测试要求矛盾/)
})

test('sends a review to the chosen model, and refuses to send what was not shown', async () => {
  const { plugin, view, send } = reviewed({ settings: { reviewModel: { provider: 'p', model: 'big' } } })
  await plugin.exports.checkup()
  const early = await plugin.hook('view.action', { view: 'deep', action: 'review', params: {}, locale: 'en' })
  assert.match(early.error, /out of date/)
  assert.match(await view('deep'), /big \(p\)/)
  await send()
  assert.deepEqual(plugin.questions.map((q) => [q.provider, q.model]), [['p', 'big'], ['p', 'big']])
})

test('keeps the half of a review that worked and says what failed', async () => {
  const { plugin, view, send } = reviewed({ modelsAsk: ({ prompt }) => {
    if (prompt.includes('<files>')) throw new Error('no allowance left')
    return JSON.stringify({ groups: [{ ids: JSON.parse(prompt.match(/<data>\n(.*)\n<\/data>/s)[1]).map((d) => d.id), why: '好' }] })
  } })
  await plugin.exports.checkup()
  await view('deep')
  await send()
  const page = await view('checkup')
  assert.match(page, /no allowance left/)
  assert.match(page, /功能重复/)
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
