import { useEffect, useState } from 'react'
import { Plus, Power } from 'lucide-react'
import { api, type EngineConfig } from '../api/client'

export function AdminPage() {
  const [engines, setEngines] = useState<EngineConfig[]>([])
  const [metrics, setMetrics] = useState({ totalActiveSubscribers: 0, totalScansRun: 0, safeScans: 0, vulnerableScans: 0, quotaUtilization: 0 })
  const [registerOpen, setRegisterOpen] = useState(false)
  const [engineCode, setEngineCode] = useState('SECRET_SCANNER')

  const refresh = () => {
    api.admin.engines().then((response) => setEngines(response.data)).catch(() => undefined)
    api.admin.metrics().then((response) => setMetrics(response.data)).catch(() => undefined)
  }

  useEffect(refresh, [])

  const toggle = async (engineCode: string) => {
    await api.admin.toggleEngine(engineCode)
    refresh()
  }

  const register = async () => {
    await api.admin.registerEngine({
      engineCode,
      name: engineCode.replaceAll('_', ' ').toLowerCase(),
      description: 'Registered future security engine',
      isActive: false,
      version: '1.0.0',
    })
    setRegisterOpen(false)
    refresh()
  }

  return (
    <div className="p-6">
      <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-amux">Platform Control</p>
      <h1 className="mt-1 text-2xl font-black">Admin console</h1>
      <div className="mt-6 grid grid-cols-4 gap-4">
        <Metric title="Active subscribers" value={metrics.totalActiveSubscribers} />
        <Metric title="Total scans" value={metrics.totalScansRun} />
        <Metric title="Safe scans" value={metrics.safeScans} />
        <Metric title="Vulnerable scans" value={metrics.vulnerableScans} />
      </div>
      <div className="mt-6 flex items-center justify-between">
        <h2 className="text-lg font-bold">Engine registry</h2>
        <button className="secondary-button" onClick={() => setRegisterOpen(!registerOpen)}><Plus size={14} /> Register engine</button>
      </div>
      {registerOpen && (
        <div className="mt-3 flex gap-2 rounded-md border border-hairline bg-charcoal p-4">
          <select className="toolbar-select" value={engineCode} onChange={(event) => setEngineCode(event.target.value)}>
            <option>SECRET_SCANNER</option>
            <option>BROKEN_AUTH</option>
          </select>
          <button className="primary-button" onClick={register}>Register</button>
        </div>
      )}
      <div className="mt-4 overflow-hidden rounded-md border border-hairline">
        <table className="w-full text-left text-sm">
          <thead className="bg-charcoal text-xs text-zinc-400"><tr><th className="px-4 py-3">Engine</th><th className="px-4 py-3">Version</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Control</th></tr></thead>
          <tbody>
            {engines.map((engine) => (
              <tr key={engine.engineCode} className="border-t border-hairline bg-obsidian">
                <td className="px-4 py-4"><p className="font-mono text-xs">{engine.engineCode}</p><p className="mt-1 text-xs text-zinc-500">{engine.description}</p></td>
                <td className="px-4 py-4 font-mono text-xs">{engine.version}</td>
                <td className="px-4 py-4"><span className={engine.isActive ? 'status-safe' : 'status-vulnerable'}>{engine.isActive ? 'ACTIVE' : 'DISABLED'}</span></td>
                <td className="px-4 py-4"><button className="table-action" onClick={() => toggle(engine.engineCode)}><Power size={13} /> Toggle</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function Metric({ title, value }: { title: string; value: number }) {
  return <div className="rounded-md border border-hairline bg-charcoal p-5"><p className="text-xs text-zinc-400">{title}</p><p className="mt-3 text-3xl font-black">{value}</p></div>
}
