import { useState } from 'react'
import { ArrowDown, ArrowRight, Check, Copy, GitBranch, LockKeyhole, ShieldCheck, Terminal } from 'lucide-react'

const commands = [
  'npx zeroflaw connect',
  'npx zeroflaw scan',
  'npx zeroflaw scan --file src/controllers/userController.js --lines 45-80',
  'npx zeroflaw report --format pdf',
]

export function GuidePage() {
  const [copied, setCopied] = useState<number | null>(null)

  const copy = async (command: string, index: number) => {
    await navigator.clipboard.writeText(command)
    setCopied(index)
    window.setTimeout(() => setCopied(null), 1400)
  }

  return (
    <div>
      <section className="mx-auto grid max-w-7xl gap-12 px-5 pb-24 pt-20 lg:grid-cols-[1.1fr_0.9fr] lg:items-center lg:pt-28">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald/30 bg-emerald/5 px-3 py-1.5 font-mono text-xs text-emerald">
            <LockKeyhole size={13} /> LOCAL-FIRST SQLi ANALYSIS
          </div>
          <h1 className="mt-7 max-w-3xl text-5xl font-black leading-[1.05] tracking-tight sm:text-6xl">
            Find injection risks.<br /><span className="text-amux">Keep your code.</span>
          </h1>
          <p className="mt-6 max-w-xl text-lg leading-8 text-zinc-400">
            ZeroFlaw analyzes your project on your machine with Tree-sitter. The CLI never sends source files or raw snippets to the dashboard.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <a className="inline-flex h-12 items-center gap-2 rounded-md bg-amux px-5 font-semibold hover:bg-blue-600" href="#install">
              Get started <ArrowRight size={16} />
            </a>
            <a className="inline-flex h-12 items-center gap-2 rounded-md border border-hairline px-5 font-semibold text-zinc-300 hover:border-zinc-500" href="#privacy">
              <ShieldCheck size={16} /> Privacy by design
            </a>
          </div>
          <p className="mt-5 text-xs text-zinc-500">The launcher downloads a platform-specific native CLI to your global ZeroFlaw cache.</p>
        </div>
        <div className="rounded-xl border border-hairline bg-charcoal p-5 shadow-2xl shadow-black/30">
          <div className="mb-5 flex items-center gap-2 border-b border-hairline pb-4 font-mono text-xs text-zinc-500">
            <Terminal size={15} className="text-amux" /> QUICK COMMANDS <ArrowDown size={13} className="ml-auto" />
          </div>
          <div className="space-y-3">
            {commands.map((command, index) => (
              <div key={command} className="flex items-center gap-3 rounded-md border border-hairline bg-obsidian px-3 py-3">
                <span className="select-none font-mono text-xs text-emerald">$</span>
                <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap font-mono text-xs text-zinc-200">{command}</code>
                <button aria-label={`Copy ${command}`} className="shrink-0 text-zinc-500 hover:text-white" onClick={() => void copy(command, index)}>
                  {copied === index ? <Check size={15} className="text-emerald" /> : <Copy size={15} />}
                </button>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section id="install" className="border-y border-hairline bg-charcoal/50">
        <div className="mx-auto grid max-w-7xl gap-10 px-5 py-16 md:grid-cols-3">
          <Feature icon={<Terminal size={19} />} title="Run it where your code lives" description="Scan your whole repository, a single file, or a selected line range from the terminal." />
          <Feature icon={<ShieldCheck size={19} />} title="Actionable SQLi findings" description="Tree-sitter syntax analysis helps trace dynamic SQL to database execution sinks." />
          <Feature icon={<GitBranch size={19} />} title="Repository-aware reports" description="Link your project to a GitHub repository and review scan history by repository and branch." />
        </div>
      </section>

      <section id="how-it-works" className="mx-auto grid max-w-7xl gap-12 px-5 py-20 md:grid-cols-2">
        <div>
          <p className="font-mono text-xs uppercase tracking-[0.2em] text-amux">A local workflow</p>
          <h2 className="mt-3 text-3xl font-bold">Scan first. Sync metadata only.</h2>
          <p className="mt-4 leading-7 text-zinc-400">
            The native CLI analyzes files locally, stores its latest detailed report in the ignored <code>.zeroflaw</code> folder, and syncs only repository and finding metadata after you connect an account.
          </p>
        </div>
        <div id="privacy" className="rounded-xl border border-emerald/20 bg-emerald/5 p-6">
          <div className="flex items-center gap-3 text-emerald"><LockKeyhole size={20} /><h3 className="font-bold">Privacy contract</h3></div>
          <ul className="mt-5 space-y-3 text-sm leading-6 text-zinc-300">
            <li>• File contents, code snippets, and fixes stay on your machine.</li>
            <li>• Sync includes repository name, branch, commit hash, scan counts, score, and finding metadata only.</li>
            <li>• Local reports may include snippets; dashboard reports contain metadata only.</li>
            <li>• Repository connection and report export are initiated by you.</li>
          </ul>
        </div>
      </section>
    </div>
  )
}

function Feature({ icon, title, description }: { icon: React.ReactNode; title: string; description: string }) {
  return <article>
    <div className="mb-4 inline-flex rounded-md border border-hairline bg-obsidian p-3 text-amux">{icon}</div>
    <h3 className="font-bold">{title}</h3>
    <p className="mt-2 text-sm leading-6 text-zinc-400">{description}</p>
  </article>
}
