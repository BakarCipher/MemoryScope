import { useState, useEffect } from "react";
type Row = Record<string, any>;
function download(content: string, type: string, name: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}
export default function ArtifactTable({
  rows,
  search = "",
}: {
  rows: Row[];
  search?: string;
}) {
  const [page, setPage] = useState(0);
  const [sort, setSort] = useState({ key: "", ascending: true });
  const filtered = rows
    .filter((r) =>
      JSON.stringify(r).toLowerCase().includes(search.toLowerCase()),
    )
    .sort((a, b) => {
      if (!sort.key) return 0;
      const x = a[sort.key],
        y = b[sort.key];
      return (
        (typeof x === "number" && typeof y === "number"
          ? x - y
          : String(x ?? "").localeCompare(String(y ?? ""))) *
        (sort.ascending ? 1 : -1)
      );
    });
  const keys = Array.from(new Set(filtered.flatMap((r) => Object.keys(r))))
    .filter((k) => k !== "__children")
    .slice(0, 16);
  useEffect(() => setPage(0), [search]);
  useEffect(() => {
    if (page * 25 >= filtered.length && page) setPage(0);
  }, [filtered.length, page]);
  const stringify = (v: any) =>
    typeof v === "object" ? JSON.stringify(v) : String(v ?? "—");
  async function audit(format: string) {
    const caseId = localStorage.getItem("case");
    if (caseId) {
      const response = await fetch(`/api/cases/${caseId}/exports`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-MemoryScope": "1" },
        body: JSON.stringify({ format, count: filtered.length }),
      });
      if (!response.ok) {
        alert(
          "Export audit failed. Select an accessible investigation and retry.",
        );
        return false;
      }
    }
    return true;
  }
  async function csv() {
    if (!(await audit("csv"))) return;
    const cell = (v: any) => {
      let value = stringify(v);
      if (/^[=+\-@\t\r]/.test(value)) value = "'" + value;
      return '"' + value.replaceAll('"', '""') + '"';
    };
    download(
      [
        keys.map(cell).join(","),
        ...filtered.map((r) => keys.map((k) => cell(r[k])).join(",")),
      ].join("\r\n"),
      "text/csv",
      "memoryscope-artifacts.csv",
    );
  }
  return (
    <>
      <div className="table-actions">
        <span>Actual stored artifacts · {filtered.length} records</span>
        <button disabled={!filtered.length} onClick={csv}>
          Export CSV
        </button>
        <button
          disabled={!filtered.length}
          onClick={async () => {
            if (await audit("json"))
              download(
                JSON.stringify(filtered, null, 2),
                "application/json",
                "memoryscope-artifacts.json",
              );
          }}
        >
          Export JSON
        </button>
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              {keys.map((k) => (
                <th key={k}>
                  <button
                    onClick={() =>
                      setSort({
                        key: k,
                        ascending: sort.key === k ? !sort.ascending : true,
                      })
                    }
                  >
                    {k.replaceAll("_", " ")}{" "}
                    {sort.key === k ? (sort.ascending ? "↑" : "↓") : ""}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.slice(page * 25, page * 25 + 25).map((r, i) => (
              <tr key={i}>
                {keys.map((k) => (
                  <td key={k}>{stringify(r[k])}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {!filtered.length && (
          <div className="empty">
            <h3>No records to display.</h3>
            <p>Run a compatible analysis or adjust your search.</p>
          </div>
        )}
      </div>
      <div className="pagination">
        <span>{filtered.length} records</span>
        <button disabled={!page} onClick={() => setPage(page - 1)}>
          Previous
        </button>
        <span>{page + 1}</span>
        <button
          disabled={(page + 1) * 25 >= filtered.length}
          onClick={() => setPage(page + 1)}
        >
          Next
        </button>
      </div>
    </>
  );
}
