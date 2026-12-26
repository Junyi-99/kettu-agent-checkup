// Runs both checkups on a made-up home with the real claude and codex and no account. Nothing is
// spent: each program must understand its arguments and stop for want of a sign-in. Meant for CI.
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { loadPlugin } from '@kettuai/plugin-api/testing'

const windows = process.platform === 'win32'
const home = fs.realpathSync.native(fs.mkdtempSync(path.join(process.env.RUNNER_TEMP ?? os.tmpdir(), 'checkup-')))
const put = (p, text) => {
  fs.mkdirSync(path.dirname(path.join(home, p)), { recursive: true })
  fs.writeFileSync(path.join(home, p), text)
}
const skill = (name) => `---\nname: ${name}\ndescription: Use when asked\n---\nDo it.\n`
put('.claude/CLAUDE.md', '- Always run all tests\n- Run only related tests\n')
put('.codex/config.toml', '')
put('.agents/skills/shared/SKILL.md', skill('shared'))
for (let i = 0; i < 60; i++) put(`.claude/skills/s${i}/SKILL.md`, skill(`s${i}`))
// One that was just installed is not judged yet.
for (let i = 0; i < 60; i++) fs.utimesSync(path.join(home, `.claude/skills/s${i}`), new Date(0), new Date(0))
for (let i = 0; i < 400; i++) put(`.claude/projects/p${i % 9}/${i}.jsonl`, `{"id":"toolu_${i}","name":"Skill","input":{"skill":"s1"}}\n`)
for (let i = 0; i < 200; i++) put(`.codex/sessions/2026/12/01/${i}.jsonl`, `{"type":"session_meta","payload":{"originator":"codex_cli"}}\n{"timestamp":"2026-12-01T00:00:00Z","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Make page ${i} of the shop load faster"}]}}\n`)

const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(ANTHROPIC|CLAUDE|OPENAI|CODEX|MSYS|MINGW)/i.test(k)))
const processRun = ({ command, args = [], shell, input = '', env: more = {} }) => new Promise((resolve, reject) => {
  if (shell) [command, args] = ['cmd.exe', ['/d', '/s', '/c', `"${command}"`]]
  const child = spawn(command, args, { cwd: home, env: { ...env, HOME: home, ...(windows ? { USERPROFILE: home } : {}), ...more }, windowsVerbatimArguments: !!shell })
  let stdout = ''
  let stderr = ''
  child.stdout.setEncoding('utf8').on('data', (x) => (stdout += x))
  child.stderr.setEncoding('utf8').on('data', (x) => (stderr += x))
  child.stdin.on('error', () => {})
  child.on('error', () => reject(new Error(`There is no program ${command}`)))
  child.on('close', (exitCode) => resolve({ exitCode, stdout, stderr }))
  child.stdin.end(input)
})

const plugin = loadPlugin(path.resolve(import.meta.dirname, '..'), { now: Date.now(), processRun })
const view = (name) => plugin.hook('view.data', { view: name, params: {}, locale: 'en' })
for (const run of ['first', 'second']) {
  const from = Date.now()
  await plugin.exports.checkup()
  console.log(`quick checkup, ${run}: ${Date.now() - from} ms`)
}
const unit = plugin.storage.get('report')?.units.find((u) => u.name === 's1')
console.log('counted:', unit?.calls, 'calls in', unit?.sessions, 'sessions')
if (unit?.calls !== 400) process.exitCode = 1
await view('deep')
await plugin.hook('view.action', { view: 'deep', action: 'review', params: {}, values: {}, locale: 'en' })
/** @type {any} */
let notice
for (let i = 0; i < 240 && !notice; i++) {
  await new Promise((ok) => setTimeout(ok, 1000))
  notice = (await view('checkup')).blocks.find((b) => b.type === 'notice' && b.tone === 'warning')
}
console.log(notice?.text ?? 'no answer within 4 minutes')
const lines = (notice?.text ?? '').split('\n').filter((l) => l.includes('：'))
if (lines.length !== 3 || !lines.every((l) => /log(ged)? ?in|sign|api key|401|unauthori[sz]ed|authenticat/i.test(l))) process.exitCode = 1
