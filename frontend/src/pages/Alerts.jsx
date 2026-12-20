import { useEffect, useState } from "react";
import { api, fmt } from "../api.js";
import LabelBadge from "../components/LabelBadge.jsx";

const REFRESH_MS = 5000;

function when(iso) {
  return new Date(iso).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function lasted(a) {
  const secs = a.windows * 5;              // every window is 5 seconds long
  return secs < 60 ? `${secs} s` : `${Math.floor(secs / 60)} min ${secs % 60} s`;
}

export default function Alerts({ user }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  async function load() {
    try { setData(await api.alerts(100)); setError(""); }
    catch (e) { setError(e.message); }
  }

  useEffect(() => {
    load();
    const timer = setInterval(load, REFRESH_MS);
    return () => clearInterval(timer);
  }, []);

  async function ack(id) {
    try { await api.ackAlert(id); load(); }
    catch (e) { setError(e.message); }
  }

  const rows = data ? data.alerts : [];

  return (
    <div className="page">
      <header className="page-head">
        <h1>Alerts</h1>
        <p className="muted">
          Attacks Model B spotted in live traffic. One attacker doing the same thing for a while is one alert.
        </p>
      </header>

      {error && <div className="panel form-error">{error}</div>}

      <div className="panel table-panel">
        <table className="table">
          <thead>
            <tr>
              <th>Started</th><th>Attack</th><th>From</th><th className="num">Confidence</th>
              <th className="num">Lasted</th><th className="num">Packets</th><th>Status</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} className={a.acknowledged ? "row-done" : ""}>
                <td className="mono muted">{when(a.ts)}</td>
                <td><LabelBadge label={a.attack_type} /></td>
                <td className="mono">{a.attacker}</td>
                <td className="num mono">{Math.round(a.confidence * 100)}%</td>
                <td className="num mono">{lasted(a)}</td>
                <td className="num mono">{fmt(a.packets)}</td>
                <td>
                  {a.acknowledged
                    ? <span className="muted">Seen</span>
                    : user.role === "admin"
                      ? <button className="btn-ghost btn-small" onClick={() => ack(a.id)}>Mark as seen</button>
                      : <span>New</span>}
                </td>
              </tr>
            ))}
            {data && rows.length === 0 && (
              <tr><td colSpan={7} className="empty">No attacks detected yet</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
