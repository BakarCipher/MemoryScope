import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  BrowserRouter,
  Routes,
  Route,
  Link,
  useNavigate,
} from "react-router-dom";
import { motion, MotionConfig } from "motion/react";
import { ReactFlow, Background, Controls, type Node } from "@xyflow/react";
import { AreaChart, Area, ResponsiveContainer, Tooltip, XAxis } from "recharts";
import {
  Fingerprint,
  ArrowUpRight,
  Plus,
  Search,
  ShieldCheck,
  Layers,
  Activity,
  FolderOpen,
  ChevronRight,
  LogOut,
  Menu,
  Upload,
  Download,
  Play,
  CheckCircle,
  Eye,
  EyeOff,
} from "lucide-react";
import "@xyflow/react/dist/style.css";
import "./style.css";
import Table from "./ArtifactTable";
type Row = Record<string, any>;
async function api(path: string, init: RequestInit = {}) {
  const response = await fetch("/api" + path, {
    ...init,
    headers: {
      "X-MemoryScope": "1",
      ...(init.body instanceof FormData
        ? {}
        : { "Content-Type": "application/json" }),
      ...init.headers,
    },
  });
  if (!response.ok) {
    let detail;
    try {
      detail = (await response.json()).detail;
    } catch {
      detail = response.statusText;
    }
    throw Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return response.json();
}
const client = new QueryClient({
  defaultOptions: { queries: { retry: false } },
});
const sections = [
  "Overview",
  "Investigation Cases",
  "Memory Images",
  "Process Analysis",
  "Process Tree",
  "Network Artifacts",
  "Malware Artifact Analysis",
  "DLL & Kernel Modules",
  "Registry Analysis",
  "Strings & IOC Extraction",
  "YARA Scanner",
  "Hex Viewer",
  "Forensic Timeline",
  "Evidence Management",
  "Chain of Custody",
  "Reports",
  "Settings",
];
const pluginFor: Record<string, string[]> = {
  "Process Analysis": [
    "info",
    "processes",
    "scan",
    "cmdline",
    "environment",
    "handles",
  ],
  "Process Tree": ["tree", "processes"],
  "Network Artifacts": ["network"],
  "Malware Artifact Analysis": ["malfind"],
  "DLL & Kernel Modules": ["dlls", "modules", "drivers"],
  "Registry Analysis": ["hives", "registry"],
  "Strings & IOC Extraction": ["iocs", "strings"],
  "YARA Scanner": ["yara"],
};
function Brand() {
  return (
    <Link className="brand" to="/">
      <span className="brand-icon">
        <Fingerprint size={26} />
      </span>
      <span>
        BAKARCIPHER<small>MEMORYSCOPE</small>
      </span>
    </Link>
  );
}
function DeveloperCredit() {
  return (
    <span className="developer-credit">
      <span>Created by <a href="https://www.linkedin.com/in/bakarcipher/">BakarCipher</a></span>
    </span>
  );
}
function Chip() {
  return (
    <div className="chip-stage" aria-label="Illustrative memory scan animation">
      <div className="orbit orbit-one" />
      <div className="orbit orbit-two" />
      <motion.div
        className="chip"
        animate={{ y: [0, -12, 0] }}
        transition={{ duration: 5, repeat: Infinity }}
      >
        <Fingerprint size={72} />
        <b>MEMORYSCOPE</b>
        <small>FORENSIC ANALYSIS ENGINE</small>
        <div className="scan-line" />
      </motion.div>
      {Array.from({ length: 12 }, (_, i) => (
        <span
          key={i}
          className="memory-bit"
          style={{
            left: `${15 + (i % 4) * 23}%`,
            top: `${10 + Math.floor(i / 4) * 36}%`,
            animationDelay: `${i * 0.2}s`,
          }}
        />
      ))}
      <span className="chip-caption">
        ILLUSTRATIVE VISUALIZATION · NO LIVE DATA
      </span>
    </div>
  );
}
function Landing() {
  return (
    <div className="landing">
      <header>
        <Brand />
        <nav>
          <a href="#capabilities">Capabilities</a>
          <a href="#workflow">Workflow</a>
          <Link to="/login">Sign in</Link>
          <Link className="button primary" to="/register">
            Get started <ArrowUpRight size={16} />
          </Link>
        </nav>
      </header>
      <main>
        <section className="hero">
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
          >
            <div className="eyebrow">
              <span /> DIGITAL EVIDENCE. CLEARER ANSWERS.
            </div>
            <h1>
              Every byte
              <br />
              tells a <em>story.</em>
            </h1>
            <p>
              Uncover the evidence hidden in memory. A focused investigation
              workspace for process forensics, malware indicators, and
              defensible findings.
            </p>
            <div className="actions">
              <Link className="button primary" to="/register">
                Start an investigation <ArrowUpRight size={18} />
              </Link>
              <a className="button" href="#workflow">
                Explore the workflow
              </a>
            </div>
            <div className="hero-trust">
              <ShieldCheck size={17} /> Read-only analysis <span>•</span>{" "}
              Evidence integrity <span>•</span> Traceable custody
            </div>
          </motion.div>
          <Chip />
        </section>
        <div className="statement">
          <span>CAPTURE. ANALYZE. REVEAL.</span>
          <p>From raw memory to a documented investigation.</p>
          <span>01 — 04</span>
        </div>
        <section id="capabilities" className="feature-grid">
          {[
            [
              "01",
              "Memory, examined.",
              "Use Volatility 3 to recover supported processes, connections, modules, and registry artifacts.",
            ],
            [
              "02",
              "Indicators, connected.",
              "Examine suspicious regions, scan with YARA, and extract IOCs without contacting external hosts.",
            ],
            [
              "03",
              "Evidence, preserved.",
              "Hash original images, record investigative actions, and export case findings with custody history.",
            ],
          ].map(([n, title, desc]) => (
            <motion.article
              key={n}
              initial={{ opacity: 0, y: 25 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true }}
            >
              <span className="feature-number">{n}</span>
              <h3>{title}</h3>
              <p>{desc}</p>
              <ShieldCheck size={23} />
            </motion.article>
          ))}
        </section>
        <section id="workflow" className="workflow">
          <div className="eyebrow">A DELIBERATE INVESTIGATION</div>
          <h2>
            Follow the evidence.
            <br />
            Keep the context.
          </h2>
          <div className="workflow-grid">
            {[
              "Create a case",
              "Preserve the image",
              "Analyze artifacts",
              "Report your findings",
            ].map((x, i) => (
              <div key={x}>
                <span>0{i + 1}</span>
                <h3>{x}</h3>
                <p>
                  {
                    [
                      "Define scope, objectives, and priority.",
                      "Upload authorized evidence and verify hashes.",
                      "Run compatible engines and inspect actual output.",
                      "Collect evidence and export documented results.",
                    ][i]
                  }
                </p>
              </div>
            ))}
          </div>
        </section>
        <section className="demo" style={{ padding: "35px 30px 70px" }}>
          <div className="eyebrow">
            ILLUSTRATIVE PROCESS PREVIEW · DEMONSTRATION DATA
          </div>
          <h2 style={{ fontSize: 32, marginTop: 20 }}>
            See the relationships.
          </h2>
          <p>
            Explore, search, zoom, and inspect a clearly labeled demonstration
            graph. Your investigation graphs use recovered artifacts.
          </p>
          <ProcessGraph
            rows={[
              { PID: 4, PPID: 0, ImageFileName: "System (demo)" },
              { PID: 420, PPID: 4, ImageFileName: "services.exe (demo)" },
              { PID: 980, PPID: 420, ImageFileName: "svchost.exe (demo)" },
              { PID: 1300, PPID: 420, ImageFileName: "sample-app.exe (demo)" },
            ]}
          />
        </section>
        <section className="cta">
          <Fingerprint size={40} />
          <h2>A clearer view of volatile evidence.</h2>
          <Link className="button primary" to="/login">
            Open the laboratory <ArrowUpRight size={18} />
          </Link>
        </section>
      </main>
      <footer>
        <Brand />
        <span>
          Authorized investigations only. © {new Date().getFullYear()}{" "}
          BakarCipher
        </span>
        <DeveloperCredit />
      </footer>
    </div>
  );
}
function Auth({ register = false }: { register?: boolean }) {
  const navigate = useNavigate();
  const [error, setError] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <div className="auth">
      <aside>
        <Brand />
        <div>
          <div className="eyebrow">THE FORENSIC WORKSPACE</div>
          <h1>
            Clarity starts
            <br />
            with <em>evidence.</em>
          </h1>
          <Chip />
        </div>
        <small>Capture. Analyze. Reveal.</small>
      </aside>
      <main>
        <div className="auth-form">
          <span className="eyebrow">BAKARCIPHER MEMORYSCOPE</span>
          <h2>{register ? "Create your account" : "Welcome to the lab."}</h2>
          <p>
            {register
              ? "Begin an authorized investigation."
              : "Sign in to continue your investigation."}
          </p>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setBusy(true);
              setError("");
              const f = new FormData(e.currentTarget);
              try {
                await api("/auth/" + (register ? "register" : "login"), {
                  method: "POST",
                  body: JSON.stringify(Object.fromEntries(f)),
                });
                if (register) navigate("/login");
                else navigate("/app");
              } catch (e) {
                setError(String(e));
              } finally {
                setBusy(false);
              }
            }}
          >
            <label>
              Email address
              <input
                type="email"
                name="email"
                placeholder="investigator@example.com"
                required
              />
            </label>
            <label>
              Password
              <div className="password">
                <input
                  type={show ? "text" : "password"}
                  name="password"
                  minLength={12}
                  required
                  placeholder="At least 12 characters"
                />
                <button
                  type="button"
                  aria-label="Toggle password visibility"
                  onClick={() => setShow(!show)}
                >
                  {show ? <EyeOff size={17} /> : <Eye size={17} />}
                </button>
              </div>
            </label>
            {error && <div className="error">{error}</div>}
            <button className="primary" disabled={busy}>
              {busy ? "Please wait…" : register ? "Create account" : "Sign in"}
              <ArrowUpRight size={17} />
            </button>
          </form>
          <p>
            {register ? "Already have an account?" : "New to MemoryScope?"}{" "}
            <Link to={register ? "/login" : "/register"}>
              {register ? "Sign in" : "Create an account"}
            </Link>
          </p>
          <p>
            <Link to="/forgot">Forgot your password?</Link>
          </p>
          <small className="muted">
            Access is restricted to authorized forensic investigations.
          </small>
        </div>
      </main>
    </div>
  );
}
function Empty({ text }: { text: string }) {
  return (
    <div className="empty">
      <Layers size={30} />
      <h3>Evidence starts here.</h3>
      <p>{text}</p>
    </div>
  );
}
function flatten(rows: Row[]): Row[] {
  return rows.flatMap((r) => [r, ...flatten(r.__children || [])]);
}
function ProcessGraph({ rows }: { rows: Row[] }) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<Row>();
  const [folded, setFolded] = useState<Set<number>>(new Set());
  const flat = flatten(rows);
  function hidden(r: Row, visited = new Set<number>()): boolean {
    if (visited.has(r.PID)) return false;
    visited.add(r.PID);
    const parents = flat.filter((p) => p.PID === r.PPID && p.PID !== r.PID);
    if (parents.length !== 1) return false;
    return folded.has(r.PPID) || hidden(parents[0], visited);
  }
  const nodes: Node[] = flat
    .map((r, i) => ({ r, i }))
    .filter(
      ({ r }) =>
        !hidden(r) &&
        JSON.stringify(r).toLowerCase().includes(query.toLowerCase()),
    )
    .map(({ r, i }) => ({
      id: String(i),
      position: { x: (i % 4) * 230, y: Math.floor(i / 4) * 120 },
      data: {
        label: `${r.ImageFileName || r.Name || "Process"} · ${r.PID ?? "?"}`,
      },
    }));
  const edges = nodes.flatMap((n) => {
    const row = flat[Number(n.id)];
    const candidates = flat
      .map((r, i) => ({ r, i }))
      .filter(({ r }) => r.PID === row.PPID && r.PID !== row.PID);
    return candidates.length === 1 &&
      nodes.some((n) => n.id === String(candidates[0].i))
      ? [{ id: "e" + n.id, source: String(candidates[0].i), target: n.id }]
      : [];
  });
  return (
    <>
      <p className="muted">
        PID relationships are shown only for unique parent candidates. PID reuse
        requires timestamp review.
      </p>
      <input
        placeholder="Find process…"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
      />
      <div className="actions" style={{ marginTop: 12 }}>
        <button
          onClick={() => {
            const url = URL.createObjectURL(
              new Blob(
                [
                  JSON.stringify(
                    {
                      nodes,
                      edges,
                      source:
                        "MemoryScope process relationships; inspect timestamps for PID reuse",
                    },
                    null,
                    2,
                  ),
                ],
                { type: "application/json" },
              ),
            );
            const a = document.createElement("a");
            a.href = url;
            a.download = "process-graph.json";
            a.click();
            URL.revokeObjectURL(url);
          }}
        >
          Export graph JSON
        </button>
        {selected && (
          <button
            onClick={() =>
              setFolded((old) => {
                const next = new Set(old);
                if (next.has(selected.PID)) next.delete(selected.PID);
                else next.add(selected.PID);
                return next;
              })
            }
          >
            {folded.has(selected.PID) ? "Expand" : "Collapse"} selected
            descendants
          </button>
        )}
        <button disabled={!folded.size} onClick={() => setFolded(new Set())}>
          Expand all
        </button>
      </div>
      <div className="graph">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          colorMode="dark"
          onNodeClick={(_, n) => setSelected(flat[Number(n.id)])}
        >
          <Background />
          <Controls />
        </ReactFlow>
      </div>
      {selected && <pre>{JSON.stringify(selected, null, 2)}</pre>}
    </>
  );
}
function Recovery({ reset = false }: { reset?: boolean }) {
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <div className="center">
      <div className="auth-form">
        <Brand />
        <h2 style={{ marginTop: 30 }}>
          {reset ? "Reset your password" : "Recover account access"}
        </h2>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            const f = new FormData(e.currentTarget);
            try {
              const body = reset
                ? {
                    password: f.get("password"),
                    token: new URLSearchParams(location.search).get("token"),
                  }
                : { email: f.get("email") };
              const result = await api(
                "/auth/" + (reset ? "reset" : "forgot"),
                { method: "POST", body: JSON.stringify(body) },
              );
              setMessage(result.message);
            } catch (e) {
              setMessage(String(e));
            } finally {
              setBusy(false);
            }
          }}
        >
          {reset ? (
            <label>
              New password
              <input type="password" name="password" minLength={12} required />
            </label>
          ) : (
            <label>
              Email address
              <input type="email" name="email" required />
            </label>
          )}
          <button className="primary" disabled={busy}>
            {reset ? "Reset password" : "Send reset instructions"}
          </button>
        </form>
        {message && <p role="status">{message}</p>}
        <Link to="/login">Return to sign in</Link>
      </div>
    </div>
  );
}
function App() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [section, setSection] = useState("Overview");
  const [caseId, setCaseId] = useState(localStorage.getItem("case") || "");
  const [imageId, setImageId] = useState("");
  const [search, setSearch] = useState("");
  const [collapsed, setCollapsed] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [showCase, setShowCase] = useState(false);
  const [rules, setRules] = useState(
    'rule MemoryScope_Harmless_Test : synthetic { strings: $a = "MEMORYSCOPE_BENIGN_TEST" condition: $a }',
  );
  const [registryKey, setRegistryKey] = useState(
    "Microsoft\\Windows\\CurrentVersion\\Run",
  );
  const [artifactId, setArtifactId] = useState("");
  const [extractLength, setExtractLength] = useState(256);
  const [reportType, setReportType] = useState("memory");
  const [byteQuery, setByteQuery] = useState("");
  const [hexadecimal, setHexadecimal] = useState(false);
  const [signature, setSignature] = useState<Row>();
  const [editCase, setEditCase] = useState<Row>();
  const [selectedJobId, setSelectedJobId] = useState("");
  const [hex, setHex] = useState<Row>();
  const [offset, setOffset] = useState(0);
  const me = useQuery({ queryKey: ["me"], queryFn: () => api("/auth/me") });
  const cases = useQuery<Row[]>({
    queryKey: ["cases"],
    queryFn: () => api("/cases"),
    enabled: !!me.data,
  });
  const workspace = useQuery<Row>({
    queryKey: ["workspace", caseId],
    queryFn: () => api(`/cases/${caseId}/workspace`),
    enabled: !!me.data && !!caseId,
    refetchInterval: 2500,
  });
  const engines = useQuery<Row>({
    queryKey: ["engines"],
    queryFn: () => api("/capabilities"),
    enabled: !!me.data,
  });
  const audit = useQuery<Row[]>({
    queryKey: ["audit"],
    queryFn: () => api("/audit?limit=1000"),
    enabled: me.data?.role === "SUPER_ADMIN" && section === "Audit Logs",
  });
  const health = useQuery<Row>({
    queryKey: ["health"],
    queryFn: () => api("/health"),
    enabled: me.data?.role === "SUPER_ADMIN" && section === "System Health",
    refetchInterval: 10000,
  });
  const savedRules = useQuery<Row[]>({
    queryKey: ["rules"],
    queryFn: () => api("/rules"),
    enabled: !!me.data,
  });
  const users = useQuery<Row[]>({
    queryKey: ["users"],
    queryFn: () => api("/users"),
    enabled:
      me.data?.role === "SUPER_ADMIN" &&
      ["User Management", "Staff Management"].includes(section),
  });
  const data = workspace.data;
  const images: Row[] = data?.images || [];
  const jobs: Row[] = data?.jobs || [];
  const records: Row[] = data?.records || [];
  const selectedImage = imageId || images[0]?.id;
  const relevant = jobs.filter(
    (j) =>
      (pluginFor[section] || []).includes(j.plugin) &&
      j.image_id === selectedImage,
  );
  const completed =
    relevant.find((j) => j.id === selectedJobId && j.status === "completed") ||
    relevant.find((j) => j.status === "completed");
  const rows = flatten(completed?.result?.rows || []);
  const latestResults = jobs.filter(
    (j, index) =>
      j.status === "completed" &&
      !jobs
        .slice(0, index)
        .some(
          (prior) =>
            prior.status === "completed" &&
            prior.image_id === j.image_id &&
            prior.plugin === j.plugin &&
            prior.result?.source_artifact_id === j.result?.source_artifact_id,
        ),
  );
  const artifactCount = (plugin: string) =>
    latestResults
      .filter((j) => j.plugin === plugin)
      .reduce((sum, j) => sum + flatten(j.result?.rows || []).length, 0);
  async function act(fn: () => Promise<any>, success = "Operation completed") {
    setBusy(true);
    setMessage("");
    try {
      const result = await fn();
      setMessage(success);
      await qc.invalidateQueries({ queryKey: ["workspace"] });
      await qc.invalidateQueries({ queryKey: ["cases"] });
      return result;
    } catch (e) {
      setMessage(String(e));
    } finally {
      setBusy(false);
    }
  }
  function choose(id: string) {
    setArtifactId("");
    setCaseId(id);
    localStorage.setItem("case", id);
    setImageId("");
    setHex(undefined);
  }
  function upload(file: File) {
    setBusy(true);
    setMessage("");
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `/api/cases/${caseId}/images`);
    xhr.setRequestHeader("X-MemoryScope", "1");
    xhr.upload.onprogress = (e) =>
      setProgress(Math.round((e.loaded / e.total) * 100));
    xhr.onload = () => {
      setBusy(false);
      setProgress(0);
      if (xhr.status < 300) {
        setMessage("Image preserved and hashed");
        qc.invalidateQueries({ queryKey: ["workspace"] });
      } else setMessage(xhr.responseText);
    };
    xhr.onerror = () => {
      setBusy(false);
      setMessage("Upload failed");
    };
    const form = new FormData();
    form.append("file", file);
    xhr.send(form);
  }
  if (me.isError)
    return (
      <div className="center">
        <h2>Sign in to access your laboratory.</h2>
        <Link className="button primary" to="/login">
          Sign in
        </Link>
      </div>
    );
  if (!me.data) return <div className="center">Opening laboratory…</div>;
  const admin = me.data.role === "SUPER_ADMIN";
  const title = section === "Overview" ? "Investigation overview" : section;
  return (
    <div className={`app ${collapsed ? "collapsed" : ""}`}>
      <aside className="sidebar">
        <Brand />
        <button
          className="sidebar-toggle"
          onClick={() => setCollapsed(!collapsed)}
        >
          <Menu size={18} /> Workspace
        </button>
        <div className="nav-label">INVESTIGATION</div>
        <nav>
          {[
            ...sections,
            ...(admin
              ? [
                  "User Management",
                  "Staff Management",
                  "Audit Logs",
                  "System Health",
                ]
              : []),
          ].map((s, i) => (
            <button
              key={s}
              className={s === section ? "active" : ""}
              onClick={() => {
                setSection(s);
                setSearch("");
              }}
            >
              <span className="nav-index">
                {String(i + 1).padStart(2, "0")}
              </span>
              <span className="nav-text">{s}</span>
              {s === section && <span className="nav-dot" />}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <span className="avatar">{me.data.email[0].toUpperCase()}</span>
          <div className="nav-text">
            <strong>{me.data.email}</strong>
            <small>{me.data.role.replaceAll("_", " ")}</small>
          </div>
          <button
            title="Sign out"
            onClick={async () => {
              await api("/auth/logout", { method: "POST" });
              qc.clear();
              navigate("/login");
            }}
          >
            <LogOut size={16} />
          </button>
        </div>
      </aside>
      <div className="app-body">
        <header className="topbar">
          <div>
            <span className="muted">Workspace</span>
            <ChevronRight size={14} />
            <span>{section}</span>
          </div>
          <div>
            <span className="status-dot" /> Read-only forensic engine{" "}
            <span className="top-avatar">BC</span>
          </div>
        </header>
        <main className="workspace">
          <div className="page-heading">
            <div>
              <div className="eyebrow">
                FORENSIC LABORATORY / {new Date().getFullYear()}
              </div>
              <h1>
                {title}
                <span>.</span>
              </h1>
              <p>
                Preserve the source. Examine the artifacts. Document the
                findings.
              </p>
            </div>
            <button
              className="primary"
              onClick={() => {
                setEditCase(undefined);
                setShowCase(true);
              }}
            >
              <Plus size={17} /> New case
            </button>
          </div>
          <div className="context-bar">
            <FolderOpen size={18} />
            <select
              aria-label="Active investigation"
              value={caseId}
              onChange={(e) => choose(e.target.value)}
            >
              <option value="">Select an investigation</option>
              {cases.data?.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.title}
                </option>
              ))}
            </select>
            <span className="badge">
              {data?.case?.status || "No case selected"}
            </span>
            {caseId && (
              <select
                aria-label="Active memory image"
                value={selectedImage || ""}
                onChange={(e) => {
                  setImageId(e.target.value);
                  setArtifactId("");
                  setHex(undefined);
                }}
              >
                <option value="">Select memory image</option>
                {images.map((i) => (
                  <option key={i.id} value={i.id}>
                    {i.name}
                  </option>
                ))}
              </select>
            )}
          </div>
          {message && (
            <div
              role="status"
              className={
                message.startsWith("Error") ? "notice error" : "notice"
              }
            >
              {message}
              <button onClick={() => setMessage("")}>Dismiss</button>
            </div>
          )}
          {section === "Overview" && (
            <>
              <div className="metrics">
                {[
                  ["Investigation cases", cases.data?.length || 0, FolderOpen],
                  [
                    "Images analyzed",
                    new Set(
                      jobs
                        .filter((j) => j.status === "completed")
                        .map((j) => j.image_id),
                    ).size,
                    Layers,
                  ],
                  [
                    "Processes discovered",
                    artifactCount("processes"),
                    CheckCircle,
                  ],
                  ["Suspicious regions", artifactCount("malfind"), Activity],
                  ["Network artifacts", artifactCount("network"), Layers],
                  ["YARA matches", artifactCount("yara"), ShieldCheck],
                  [
                    "Extracted evidence",
                    data?.artifacts?.length || 0,
                    FolderOpen,
                  ],
                  [
                    "Active tasks",
                    jobs.filter((j) => ["queued", "running"].includes(j.status))
                      .length,
                    Activity,
                  ],
                ].map(([label, value, Icon]: any, i) => (
                  <motion.article
                    key={label}
                    initial={{ opacity: 0, y: 12 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: i * 0.05 }}
                  >
                    <div>
                      <span>{label}</span>
                      <Icon size={18} />
                    </div>
                    <strong>{value}</strong>
                    <small>
                      {i === 0
                        ? "Accessible investigations"
                        : "Selected investigation"}
                    </small>
                  </motion.article>
                ))}
              </div>
              <div className="dashboard-grid">
                <section className="panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Investigation activity</h3>
                      <p>Recorded actions in the selected case · UTC</p>
                    </div>
                    <Activity size={19} />
                  </div>
                  {records.length ? (
                    <ResponsiveContainer width="100%" height={220}>
                      <AreaChart
                        data={Object.entries(
                          records.reduce((a: Row, r) => {
                            const day = r.created.slice(0, 10);
                            a[day] = (a[day] || 0) + 1;
                            return a;
                          }, {}),
                        )
                          .sort()
                          .map(([date, count]) => ({ date, count }))}
                      >
                        <defs>
                          <linearGradient
                            id="crimson"
                            x1="0"
                            y1="0"
                            x2="0"
                            y2="1"
                          >
                            <stop stopColor="#F43F5E" stopOpacity={0.3} />
                            <stop
                              offset="1"
                              stopColor="#F43F5E"
                              stopOpacity={0}
                            />
                          </linearGradient>
                        </defs>
                        <XAxis dataKey="date" stroke="#A1A1AA" fontSize={11} />
                        <Tooltip
                          contentStyle={{
                            background: "#242427",
                            border: "1px solid #3F3F46",
                          }}
                        />
                        <Area
                          type="monotone"
                          dataKey="count"
                          stroke="#F43F5E"
                          fill="url(#crimson)"
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  ) : (
                    <Empty text="Create a case and collect an image to begin recording investigation activity." />
                  )}
                </section>
                <section className="panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Evidence integrity</h3>
                      <p>Originals remain unchanged during analysis</p>
                    </div>
                    <ShieldCheck size={20} />
                  </div>
                  <div className="integrity-art">
                    <Fingerprint size={64} />
                  </div>
                  <h3 className="text-center">Trust starts at collection.</h3>
                  <p className="text-center muted">
                    SHA-256 and MD5 recorded for every image.
                    <br />
                    Verification is explicit and logged.
                  </p>
                  <button
                    className="wide"
                    onClick={() => setSection("Memory Images")}
                  >
                    Open memory images <ChevronRight size={16} />
                  </button>
                </section>
              </div>
              <section className="panel">
                <div className="panel-heading">
                  <h3>Recent investigation activity</h3>
                  <span className="badge">{records.length} records</span>
                </div>
                <Table
                  rows={records.slice(0, 5).map((r) => ({
                    action: r.kind,
                    timestamp_utc: r.created,
                    detail: r.detail,
                  }))}
                />
              </section>
            </>
          )}
          {section === "Investigation Cases" && (
            <section className="panel">
              <div className="toolbar">
                <Search size={17} />
                <input
                  placeholder="Search investigations…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              {cases.data
                ?.filter((c) =>
                  JSON.stringify(c)
                    .toLowerCase()
                    .includes(search.toLowerCase()),
                )
                .map((c) => (
                  <div className="case-row" key={c.id}>
                    <FolderOpen />
                    <div>
                      <strong>{c.title}</strong>
                      <small>
                        {c.id} · {c.priority}
                      </small>
                      <p>{c.objective}</p>
                    </div>
                    <span className="badge">{c.status}</span>
                    <button
                      onClick={() => {
                        setEditCase(c);
                        setShowCase(true);
                      }}
                    >
                      Edit
                    </button>
                    <button
                      onClick={() => {
                        choose(c.id);
                        setSection("Memory Images");
                      }}
                    >
                      Open <ArrowUpRight size={15} />
                    </button>
                    <button
                      onClick={() =>
                        act(
                          () =>
                            api("/cases/" + c.id, {
                              method: "PATCH",
                              body: JSON.stringify({
                                ...c,
                                status:
                                  c.status === "Archived" ? "Open" : "Archived",
                              }),
                            }),
                          "Case updated",
                        )
                      }
                    >
                      {c.status === "Archived" ? "Reopen" : "Archive"}
                    </button>
                  </div>
                ))}
              {!cases.data?.length && (
                <Empty text="Create your first investigation to define its scope and preserve evidence." />
              )}
            </section>
          )}
          {section === "Memory Images" && (
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Original memory images</h3>
                  <p>
                    RAW, MEM, DMP, VMEM and synthetic BIN · Compatibility
                    depends on symbols and engine support.
                  </p>
                </div>
              </div>
              <label className={`upload-zone ${!caseId ? "disabled" : ""}`}>
                <Upload size={28} />
                <strong>
                  {busy ? `Uploading ${progress}%` : "Preserve a memory image"}
                </strong>
                <span>
                  Select an authorized memory image. Uploads are streamed and
                  hashed.
                </span>
                <input
                  type="file"
                  disabled={!caseId || busy}
                  accept=".raw,.mem,.dmp,.vmem,.bin"
                  onChange={(e) =>
                    e.target.files?.[0] && upload(e.target.files[0])
                  }
                />
              </label>
              {images.map((i) => (
                <div className="image-card" key={i.id}>
                  <div className="panel-heading">
                    <h3>{i.name}</h3>
                    <span className="badge">
                      {(i.size / 1048576).toFixed(2)} MB
                    </span>
                  </div>
                  <code>SHA-256 {i.sha256}</code>
                  <code>MD5 {i.md5}</code>
                  <div className="actions">
                    <button
                      disabled={busy}
                      onClick={() =>
                        act(async () => {
                          const r = await api(`/images/${i.id}/verify`, {
                            method: "POST",
                          });
                          if (!r.valid) throw Error("Integrity mismatch");
                        }, "Integrity verified: SHA-256 matches collection hash")
                      }
                    >
                      <ShieldCheck size={15} /> Verify integrity
                    </button>
                    <button
                      onClick={() => {
                        setImageId(i.id);
                        setSection("Process Analysis");
                      }}
                    >
                      <Play size={15} /> Analyze
                    </button>
                    <a className="button" href={`/api/images/${i.id}/download`}>
                      <Download size={15} /> Download
                    </a>
                  </div>
                </div>
              ))}
            </section>
          )}
          {pluginFor[section] && (
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>{section}</h3>
                  <p>
                    Actual engine output. Failed or unsupported analyses remain
                    visible below.
                  </p>
                </div>
                <div className="actions">
                  {pluginFor[section].map((plugin) => (
                    <button
                      key={plugin}
                      className="primary"
                      disabled={!selectedImage || busy}
                      onClick={() =>
                        act(
                          () =>
                            api(`/images/${selectedImage}/jobs`, {
                              method: "POST",
                              body: JSON.stringify({
                                plugin,
                                rules,
                                registry_key: registryKey,
                                artifact_id: [
                                  "yara",
                                  "strings",
                                  "iocs",
                                ].includes(plugin)
                                  ? artifactId || null
                                  : null,
                              }),
                            }),
                          "Analysis queued",
                        )
                      }
                    >
                      <Play size={14} />
                      {plugin}
                    </button>
                  ))}
                </div>
              </div>
              {section === "Registry Analysis" && (
                <label>
                  Registry key (read-only; queried in available hives)
                  <input
                    value={registryKey}
                    onChange={(e) => setRegistryKey(e.target.value)}
                    placeholder="Microsoft\Windows\CurrentVersion\Run"
                  />
                  <small>
                    Examples: Microsoft\Windows\CurrentVersion\RunOnce;
                    ControlSet001\Services
                  </small>
                </label>
              )}
              {["YARA Scanner", "Strings & IOC Extraction"].includes(
                section,
              ) && (
                <label>
                  Scan source
                  <select
                    value={artifactId}
                    onChange={(e) => setArtifactId(e.target.value)}
                  >
                    <option value="">Original memory image</option>
                    {data?.artifacts
                      ?.filter((a: Row) => a.image_id === selectedImage)
                      .map((a: Row) => (
                        <option key={a.id} value={a.id}>
                          {a.description} · offset {a.offset}
                        </option>
                      ))}
                  </select>
                </label>
              )}
              {section === "YARA Scanner" && (
                <>
                  <div className="toolbar">
                    <select
                      aria-label="Saved rule"
                      onChange={(e) => {
                        const rule = savedRules.data?.find(
                          (r) => r.id === e.target.value,
                        );
                        if (rule) setRules(rule.source);
                      }}
                    >
                      <option value="">Load saved rule</option>
                      {savedRules.data?.map((r) => (
                        <option key={r.id} value={r.id}>
                          {r.name}
                        </option>
                      ))}
                    </select>
                    <button
                      onClick={() => {
                        const name = prompt("Rule name");
                        if (name)
                          act(async () => {
                            await api("/rules", {
                              method: "POST",
                              body: JSON.stringify({ name, source: rules }),
                            });
                            qc.invalidateQueries({ queryKey: ["rules"] });
                          }, "Rule validated and saved");
                      }}
                    >
                      Save rule
                    </button>
                    <label className="button">
                      Import .yar
                      <input
                        type="file"
                        accept=".yar,.yara,.txt"
                        style={{ display: "none" }}
                        onChange={async (e) => {
                          const file = e.target.files?.[0];
                          if (file) {
                            if (file.size > 100000)
                              setMessage("Rule file exceeds 100 KB");
                            else setRules(await file.text());
                          }
                        }}
                      />
                    </label>
                    <button
                      onClick={() => {
                        const url = URL.createObjectURL(
                          new Blob([rules], { type: "text/plain" }),
                        );
                        const a = document.createElement("a");
                        a.href = url;
                        a.download = "memoryscope.yar";
                        a.click();
                        URL.revokeObjectURL(url);
                      }}
                    >
                      Export rule
                    </button>
                  </div>
                  <label>
                    YARA source · starter rule is synthetic and harmless
                    <textarea
                      className="code-editor"
                      value={rules}
                      onChange={(e) => setRules(e.target.value)}
                      spellCheck={false}
                    />
                  </label>
                  <p className="muted">
                    Rules are validated before scanning. Scan timeout: 60
                    seconds. Only scan authorized evidence.
                  </p>
                </>
              )}
              {relevant.map((j) => (
                <div className="job" key={j.id}>
                  <span className={"badge " + j.status}>{j.status}</span>
                  <strong>{j.plugin}</strong>
                  <small>{j.created}</small>
                  {j.status === "completed" && (
                    <button onClick={() => setSelectedJobId(j.id)}>
                      View results
                    </button>
                  )}
                  {["queued", "running"].includes(j.status) && (
                    <button
                      onClick={() =>
                        act(
                          () => api(`/jobs/${j.id}/cancel`, { method: "POST" }),
                          "Cancellation requested",
                        )
                      }
                    >
                      Cancel
                    </button>
                  )}
                  {j.log && <pre>{j.log}</pre>}
                </div>
              ))}
              {section === "Process Analysis" &&
                data?.process_comparison?.length > 0 && (
                  <Table rows={data?.process_comparison || []} />
                )}
              {completed?.result?.findings?.map((f: Row, i: number) => (
                <div key={i} className="notice">
                  <div>
                    <strong>
                      {f.severity} · {f.confidence}
                    </strong>
                    <p style={{ margin: 0 }}>{f.reason}</p>
                  </div>
                </div>
              ))}
              <div className="toolbar">
                <Search size={16} />
                <input
                  placeholder="Search actual artifacts…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              {section === "Process Tree" && rows.length ? (
                <ProcessGraph rows={rows} />
              ) : (
                <Table rows={rows} search={search} />
              )}
            </section>
          )}
          {section === "Hex Viewer" && (
            <section className="panel">
              <h3>Read-only byte inspection</h3>
              <div className="toolbar">
                <label>
                  Byte offset{" "}
                  <input
                    type="number"
                    min="0"
                    value={offset}
                    onChange={(e) => setOffset(Number(e.target.value))}
                  />
                </label>
                <button
                  disabled={!selectedImage}
                  onClick={() =>
                    act(
                      async () =>
                        setHex(
                          await api(
                            `/images/${selectedImage}/hex?offset=${offset}`,
                          ),
                        ),
                      "Byte range loaded",
                    )
                  }
                >
                  Read 256 bytes
                </button>
                <button
                  disabled={!hex || offset < 256}
                  onClick={() => setOffset(Math.max(0, offset - 256))}
                >
                  Previous offset
                </button>
                <button disabled={!hex} onClick={() => setOffset(offset + 256)}>
                  Next offset
                </button>
              </div>
              <div className="toolbar">
                <input
                  placeholder="Search UTF-8 text or hex bytes"
                  value={byteQuery}
                  onChange={(e) => setByteQuery(e.target.value)}
                />
                <label>
                  <select
                    value={hexadecimal ? "hex" : "text"}
                    onChange={(e) => setHexadecimal(e.target.value === "hex")}
                  >
                    <option value="text">UTF-8 text</option>
                    <option value="hex">Hex bytes</option>
                  </select>
                </label>
                <button
                  disabled={!selectedImage || !byteQuery}
                  onClick={() =>
                    act(async () => {
                      const result = await api(
                        `/images/${selectedImage}/search?query=${encodeURIComponent(byteQuery)}&offset=${offset}&hexadecimal=${hexadecimal}`,
                      );
                      if (result.found_offset !== null) {
                        setOffset(result.found_offset);
                        setHex(
                          await api(
                            `/images/${selectedImage}/hex?offset=${result.found_offset}`,
                          ),
                        );
                      } else if (result.next_offset !== null) {
                        setOffset(result.next_offset);
                        throw Error(
                          "No match in this 64 MiB range; search again to continue",
                        );
                      } else throw Error("No match in the remaining range");
                    }, "Search match loaded")
                  }
                >
                  Search from offset
                </button>
                <button
                  disabled={!selectedImage}
                  onClick={() =>
                    act(
                      async () =>
                        setSignature(
                          await api(`/images/${selectedImage}/signature`),
                        ),
                      "Signature inspection completed",
                    )
                  }
                >
                  Inspect signature / PE
                </button>
              </div>
              {signature && (
                <pre className="hex">{JSON.stringify(signature, null, 2)}</pre>
              )}
              <form
                className="inline-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  const form = new FormData(e.currentTarget);
                  act(
                    () =>
                      api(`/images/${selectedImage}/extract`, {
                        method: "POST",
                        body: JSON.stringify({
                          offset,
                          length: extractLength,
                          description: form.get("description"),
                        }),
                      }),
                    "Artifact extracted, hashed, and recorded separately from original evidence",
                  );
                }}
              >
                <label>
                  Length in bytes (maximum 16 MiB)
                  <input
                    type="number"
                    min="1"
                    max="16777216"
                    value={extractLength}
                    onChange={(e) => setExtractLength(Number(e.target.value))}
                  />
                </label>
                <input
                  name="description"
                  required
                  placeholder="Artifact description / relevance"
                />
                <button disabled={!selectedImage || busy} className="primary">
                  Collect byte range
                </button>
              </form>
              {hex && (
                <pre className="hex">
                  {Array.from(
                    { length: Math.ceil(hex.hex.length / 32) },
                    (_, i) =>
                      `${(hex.offset + i * 16).toString(16).padStart(10, "0")}  ${hex.hex
                        .slice(i * 32, i * 32 + 32)
                        .match(/../g)
                        ?.join(" ")
                        .padEnd(
                          47,
                          " ",
                        )}  ${hex.ascii.slice(i * 16, i * 16 + 16)}`,
                  ).join("\n")}
                </pre>
              )}
            </section>
          )}
          {[
            "Forensic Timeline",
            "Chain of Custody",
            "Evidence Management",
          ].includes(section) && (
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>{section}</h3>
                  <p>
                    Append-only application records · timestamps in UTC ·
                    selected investigation
                  </p>
                </div>
              </div>
              {section === "Chain of Custody" && (
                <form
                  className="inline-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const f = new FormData(e.currentTarget);
                    act(
                      () =>
                        api(`/cases/${caseId}/custody`, {
                          method: "POST",
                          body: JSON.stringify({
                            image_id: selectedImage,
                            recipient: f.get("recipient"),
                            purpose: f.get("purpose"),
                          }),
                        }),
                      "Custody transfer recorded",
                    );
                  }}
                >
                  <input
                    name="recipient"
                    placeholder="Custody recipient"
                    required
                  />
                  <input
                    name="purpose"
                    placeholder="Transfer purpose"
                    required
                  />
                  <button disabled={!selectedImage} className="primary">
                    Record transfer
                  </button>
                </form>
              )}
              {section === "Evidence Management" && (
                <form
                  className="inline-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const f = new FormData(e.currentTarget);
                    act(
                      () =>
                        api(`/cases/${caseId}/evidence`, {
                          method: "POST",
                          body: JSON.stringify({
                            image_id: selectedImage,
                            description: f.get("description"),
                          }),
                        }),
                      "Evidence collected",
                    );
                  }}
                >
                  <input
                    name="description"
                    placeholder="Describe evidence and investigative relevance"
                    required
                  />
                  <button disabled={!selectedImage || busy} className="primary">
                    Collect evidence
                  </button>
                </form>
              )}
              <div className="toolbar">
                <Search size={16} />
                <input
                  placeholder="Search records…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              {section === "Evidence Management" &&
                data?.artifacts?.map((a: Row) => (
                  <div className="image-card" key={a.id}>
                    <h3>{a.description}</h3>
                    <p>
                      Extracted artifact · offset {a.offset} · {a.size} bytes
                    </p>
                    <code>SHA-256 {a.sha256}</code>
                    <div className="actions">
                      <a
                        className="button"
                        href={`/api/artifacts/${a.id}/download`}
                      >
                        Download artifact
                      </a>
                      <button
                        onClick={() =>
                          act(async () => {
                            const result = await api(
                              `/artifacts/${a.id}/verify`,
                              { method: "POST" },
                            );
                            if (!result.valid)
                              throw Error("Artifact integrity mismatch");
                          }, "Artifact integrity verified")
                        }
                      >
                        Verify integrity
                      </button>
                      <button
                        onClick={() => {
                          setImageId(a.image_id);
                          setArtifactId(a.id);
                          setSection("YARA Scanner");
                        }}
                      >
                        Scan artifact
                      </button>
                    </div>
                  </div>
                ))}
              {section === "Forensic Timeline" ? (
                <Table rows={data?.timeline || []} search={search} />
              ) : (
                <Table
                  rows={records
                    .filter(
                      (r) =>
                        section !== "Evidence Management" ||
                        r.kind === "evidence",
                    )
                    .map((r) => ({
                      id: r.id,
                      timestamp_utc: r.created,
                      action: r.kind,
                      actor: r.actor,
                      ...r.detail,
                    }))}
                  search={search}
                />
              )}
            </section>
          )}
          {section === "Reports" && (
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Investigation report</h3>
                  <p>
                    Actual case metadata, image hashes, engine results, and
                    application custody history.
                  </p>
                </div>
              </div>
              <label>
                Report type
                <select
                  value={reportType}
                  onChange={(e) => setReportType(e.target.value)}
                >
                  {Object.entries({
                    memory: "Memory Forensics Investigation",
                    process: "Process Analysis",
                    network: "Network Artifacts",
                    malware: "Malware Artifacts",
                    yara: "YARA Scan",
                    ioc: "IOC Extraction",
                    evidence: "Evidence Integrity",
                    custody: "Chain of Custody",
                  }).map(([value, label]) => (
                    <option value={value} key={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>
              <div className="report-grid" style={{ marginTop: 20 }}>
                {["pdf", "json", "csv"].map((format) => (
                  <article key={format}>
                    <Download size={28} />
                    <h2>{format.toUpperCase()}</h2>
                    <p>
                      {format === "pdf"
                        ? "Branded investigation report"
                        : format === "json"
                          ? "Full structured investigation export"
                          : "Custody and activity records"}
                    </p>
                    {caseId ? (
                      <a
                        className="button primary"
                        href={`/api/cases/${caseId}/report?format=${format}&report_type=${reportType}`}
                      >
                        Generate {format.toUpperCase()}
                      </a>
                    ) : (
                      <p>Select a case to generate a report.</p>
                    )}
                  </article>
                ))}
              </div>
            </section>
          )}
          {section === "Audit Logs" && (
            <section className="panel">
              <h3>System audit records</h3>
              <Table rows={audit.data || []} />
            </section>
          )}
          {section === "System Health" && (
            <section className="panel">
              <h3>Operational health</h3>
              <Table
                rows={Object.entries(health.data || {}).map(
                  ([check, value]) => ({ check, value }),
                )}
              />
            </section>
          )}
          {["Settings", "System Health"].includes(section) && (
            <section className="panel">
              <h3>Engine capabilities</h3>
              <p className="muted">
                Plugin availability does not establish compatibility with an
                individual image. Windows symbols may need downloading by
                Volatility.
              </p>
              <Table
                rows={Object.entries(engines.data?.versions || {}).map(
                  ([engine, version]) => ({ engine, version }),
                )}
              />
              <Table
                rows={Object.entries(engines.data?.plugins || {}).map(
                  ([action, plugin]) => ({ action, plugin }),
                )}
              />
              <p className="muted">
                Local worker: two concurrent jobs. Queue limit: eight active
                jobs. Session duration: eight hours.
              </p>
            </section>
          )}
          {["User Management", "Staff Management"].includes(section) && (
            <section className="panel">
              <h3>Account access</h3>
              <form
                className="inline-form"
                onSubmit={async (e) => {
                  e.preventDefault();
                  const form = e.currentTarget;
                  const f = new FormData(form);
                  await act(async () => {
                    await api("/users", {
                      method: "POST",
                      body: JSON.stringify(Object.fromEntries(f)),
                    });
                    qc.invalidateQueries({ queryKey: ["users"] });
                    form.reset();
                  }, "Staff account created");
                }}
              >
                <input
                  type="email"
                  name="email"
                  placeholder="Staff email"
                  required
                />
                <input
                  type="password"
                  name="password"
                  placeholder="Temporary password (12+ characters)"
                  minLength={12}
                  required
                />
                <select name="role">
                  {[
                    "INVESTIGATOR",
                    "FORENSIC_MANAGER",
                    "VIEWER",
                    "SUPER_ADMIN",
                  ].map((r) => (
                    <option key={r}>{r}</option>
                  ))}
                </select>
                <button className="primary" disabled={busy}>
                  Create staff
                </button>
              </form>
              <p className="muted">
                Role and activation changes revoke all sessions for that
                account.
              </p>
              {users.data?.map((u) => (
                <div className="case-row" key={u.id}>
                  <strong>{u.email}</strong>
                  {caseId && (
                    <>
                      <button
                        onClick={() =>
                          act(
                            () =>
                              api(`/cases/${caseId}/assignments`, {
                                method: "POST",
                                body: JSON.stringify({ user_id: u.id }),
                              }),
                            "Case assignment recorded",
                          )
                        }
                      >
                        Assign to case
                      </button>
                      <button
                        onClick={() =>
                          act(
                            () =>
                              api(`/cases/${caseId}/assignments/${u.id}`, {
                                method: "DELETE",
                              }),
                            "Case assignment removed",
                          )
                        }
                      >
                        Unassign
                      </button>
                    </>
                  )}
                  <select
                    disabled={u.id === me.data.id}
                    value={u.role}
                    onChange={(e) =>
                      act(async () => {
                        await api(`/users/${u.id}`, {
                          method: "PATCH",
                          body: JSON.stringify({
                            role: e.target.value,
                            active: u.active,
                          }),
                        });
                        qc.invalidateQueries({ queryKey: ["users"] });
                      }, "Role updated")
                    }
                  >
                    {[
                      "SUPER_ADMIN",
                      "FORENSIC_MANAGER",
                      "INVESTIGATOR",
                      "VIEWER",
                    ].map((r) => (
                      <option key={r}>{r}</option>
                    ))}
                  </select>
                  <button
                    disabled={u.id === me.data.id}
                    onClick={() =>
                      act(async () => {
                        await api(`/users/${u.id}`, {
                          method: "PATCH",
                          body: JSON.stringify({
                            role: u.role,
                            active: !u.active,
                          }),
                        });
                        qc.invalidateQueries({ queryKey: ["users"] });
                      }, "Account updated")
                    }
                  >
                    {u.active ? "Deactivate" : "Activate"}
                  </button>
                </div>
              ))}
            </section>
          )}
          <footer className="workspace-footer">
            <span>BAKARCIPHER MEMORYSCOPE</span>
            <DeveloperCredit />
            <span>
              Capture. Analyze. Reveal. <span className="status-dot" />
            </span>
          </footer>
        </main>
      </div>
      {showCase && (
        <div className="modal-backdrop">
          <motion.div
            className="modal"
            initial={{ opacity: 0, scale: 0.97 }}
            animate={{ opacity: 1, scale: 1 }}
          >
            <div className="panel-heading">
              <h2>{editCase ? "Edit investigation" : "New investigation"}</h2>
              <button onClick={() => setShowCase(false)}>Close</button>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                const f = new FormData(e.currentTarget);
                const c = await act(
                  () =>
                    api(editCase ? "/cases/" + editCase.id : "/cases", {
                      method: editCase ? "PATCH" : "POST",
                      body: JSON.stringify({
                        ...Object.fromEntries(f),
                        status: editCase?.status || "Open",
                      }),
                    }),
                  "Case created",
                );
                if (c) {
                  choose(c.id);
                  setShowCase(false);
                  setSection("Memory Images");
                }
              }}
            >
              <label>
                Case title
                <input
                  name="title"
                  defaultValue={editCase?.title}
                  required
                  maxLength={200}
                  placeholder="Investigation name"
                />
              </label>
              <label>
                Objectives
                <textarea
                  name="objective"
                  defaultValue={editCase?.objective}
                  placeholder="Document scope and authorization"
                />
              </label>
              <label>
                Priority
                <select
                  name="priority"
                  defaultValue={editCase?.priority || "Normal"}
                >
                  {["Normal", "Low", "High", "Critical"].map((p) => (
                    <option key={p}>{p}</option>
                  ))}
                </select>
              </label>
              <button className="primary" disabled={busy}>
                <Plus size={16} />
                {editCase ? "Save investigation" : "Create investigation"}
              </button>
            </form>
          </motion.div>
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <MotionConfig reducedMotion="user">
      <QueryClientProvider client={client}>
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<Landing />} />
            <Route path="/login" element={<Auth />} />
            <Route path="/register" element={<Auth register />} />
            <Route path="/forgot" element={<Recovery />} />
            <Route path="/reset" element={<Recovery reset />} />
            <Route path="/app/*" element={<App />} />
          </Routes>
        </BrowserRouter>
      </QueryClientProvider>
    </MotionConfig>
  </React.StrictMode>,
);
