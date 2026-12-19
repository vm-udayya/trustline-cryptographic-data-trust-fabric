"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  appendEvent,
  getSigningIdentity,
  registerFile,
  verifyEvidence,
  type AssetKind,
  type CheckResult,
  type Evidence,
} from "@/lib/trustline";

const STORAGE_KEY = "trustline.evidence.v1";
type AttackKind = "file" | "event" | "manifest" | "checkpoint";

const ATTACKS: { id: AttackKind; title: string; description: string }[] = [
  { id: "file", title: "1 · Tamper with the file", description: "Flip one byte of the original file after registration." },
  { id: "event", title: "2 · Rewrite history", description: "Edit a provenance event's detail without re-signing it." },
  { id: "manifest", title: "3 · Forge the manifest", description: "Rename the asset inside the signed manifest." },
  { id: "checkpoint", title: "4 · Fake the Merkle root", description: "Replace the checkpoint root with zeros." },
];

function short(value: string, length = 20): string {
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

function download(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

async function syntheticPentacamDemo(): Promise<File> {
  // Synthetic demonstration image only — no patient data, no device dependency.
  const canvas = document.createElement("canvas");
  canvas.width = 480;
  canvas.height = 320;
  const ctx = canvas.getContext("2d")!;
  const gradient = ctx.createRadialGradient(240, 160, 20, 240, 160, 220);
  gradient.addColorStop(0, "#f7c873");
  gradient.addColorStop(0.55, "#c96f2e");
  gradient.addColorStop(1, "#1b2430");
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, 480, 320);
  ctx.strokeStyle = "rgba(255,255,255,0.65)";
  for (const radius of [45, 80, 115, 150]) {
    ctx.beginPath();
    ctx.arc(240, 160, radius, 0, Math.PI * 2);
    ctx.stroke();
  }
  ctx.fillStyle = "#ffffff";
  ctx.font = "600 18px system-ui";
  ctx.fillText("SYNTHETIC DEMO — NOT PATIENT DATA", 72, 298);
  const blob = await new Promise<Blob>((resolve) => canvas.toBlob((b) => resolve(b!), "image/png"));
  return new File([blob], "pentacam-demo-synthetic.png", { type: "image/png" });
}

function sampleFile(kind: "ai" | "software" | "json"): File {
  if (kind === "ai") {
    return new File(
      [JSON.stringify({ model: "demo-model", prompt: "Summarise the quarterly report", output: "Revenue grew…", generatedAt: new Date().toISOString() }, null, 2)],
      "ai-output-demo.json",
      { type: "application/json" },
    );
  }
  if (kind === "software") {
    return new File([`trustline-demo-artifact 1.0.0\nbuilt ${new Date().toISOString()}\n`], "release-artifact.txt", { type: "text/plain" });
  }
  return new File([JSON.stringify({ sensor: "demo", readings: [21.4, 21.6, 21.5] }, null, 2)], "telemetry-demo.json", { type: "application/json" });
}

export default function Home() {
  const [evidences, setEvidences] = useState<Evidence[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [keyId, setKeyId] = useState("creating browser identity…");
  const [status, setStatus] = useState("");
  const [checks, setChecks] = useState<CheckResult[]>([]);
  const [attackChecks, setAttackChecks] = useState<CheckResult[]>([]);
  const [attackTitle, setAttackTitle] = useState("");
  const [note, setNote] = useState("");
  const fileBytes = useRef(new Map<string, ArrayBuffer>());
  const verifyEvidenceRef = useRef<Evidence | null>(null);
  const verifyFileRef = useRef<ArrayBuffer | undefined>(undefined);

  useEffect(() => {
    // Hydrate from localStorage (an external system) after first render so
    // server and client markup match.
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]") as Evidence[];
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setEvidences(saved);
      setSelectedId(saved[0]?.manifest.payload.assetId ?? null);
    } catch {
      setEvidences([]);
    }
    getSigningIdentity()
      .then((identity) => setKeyId(identity.keyId))
      .catch(() => setKeyId("Web Crypto unavailable in this browser"));
  }, []);

  const persist = useCallback((next: Evidence[]) => {
    setEvidences(next);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  }, []);

  const selected = useMemo(
    () => evidences.find((e) => e.manifest.payload.assetId === selectedId) ?? evidences[0],
    [evidences, selectedId],
  );

  const register = useCallback(
    async (file: File, kind?: AssetKind) => {
      setStatus(`Fingerprinting and signing ${file.name}…`);
      const evidence = await registerFile(file, kind);
      fileBytes.current.set(evidence.manifest.payload.assetId, await file.arrayBuffer());
      persist([evidence, ...evidences]);
      setSelectedId(evidence.manifest.payload.assetId);
      setChecks(await verifyEvidence(evidence, fileBytes.current.get(evidence.manifest.payload.assetId)));
      setStatus(`Registered ${file.name}. Manifest, provenance event and Merkle checkpoint are signed.`);
      return evidence;
    },
    [evidences, persist],
  );

  async function onUpload(files: FileList | null) {
    if (!files?.length) return;
    for (const file of [...files]) await register(file);
  }

  async function updateSelected(next: Evidence, message: string) {
    persist(evidences.map((e) => (e.manifest.payload.assetId === next.manifest.payload.assetId ? next : e)));
    setChecks(await verifyEvidence(next, fileBytes.current.get(next.manifest.payload.assetId)));
    setStatus(message);
  }

  async function runAttack(kind: AttackKind) {
    let evidence = selected;
    if (!evidence || !fileBytes.current.has(evidence.manifest.payload.assetId)) {
      evidence = await register(sampleFile("ai"), "ai-output");
    }
    const original = fileBytes.current.get(evidence.manifest.payload.assetId)!;
    const forged: Evidence = JSON.parse(JSON.stringify(evidence));
    let bytes: ArrayBuffer = original;
    if (kind === "file") {
      const copy = new Uint8Array(original.slice(0));
      copy[copy.length - 1] ^= 0xff;
      bytes = copy.buffer;
    } else if (kind === "event") {
      forged.events[0].payload.detail = "Registered earlier than it really was";
    } else if (kind === "manifest") {
      forged.manifest.payload.name = "renamed-after-signing.pdf";
    } else {
      forged.checkpoint.payload.merkleRoot = "0".repeat(64);
    }
    setAttackTitle(ATTACKS.find((a) => a.id === kind)!.title);
    setAttackChecks(await verifyEvidence(forged, bytes));
    setStatus("Attack simulated on a copy. Your registered evidence was not changed.");
  }

  async function runIndependentVerify() {
    if (!verifyEvidenceRef.current) {
      setStatus("Choose an exported trustline-evidence.json first.");
      return;
    }
    setChecks(await verifyEvidence(verifyEvidenceRef.current, verifyFileRef.current));
    setStatus("Verification ran locally in your browser — no TRUSTLINE server was trusted.");
  }

  return (
    <main>
      <header className="hero">
        <p className="eyebrow">TRUSTLINE · Cryptographic Data Trust Fabric</p>
        <h1>Give every file a verifiable identity.</h1>
        <p className="lede">
          Register → Fingerprint → Sign → Track → Transfer → Verify → Export evidence.
          Documents, images, JSON, software artifacts and AI outputs — verified
          independently, even offline, without trusting this server.
        </p>
        <p className="identity">
          Browser signing identity: <code>{keyId}</code> · ECDSA P-256 · private key
          non-extractable, held in IndexedDB
        </p>
        {status && <p className="status" role="status">{status}</p>}
      </header>

      <section aria-labelledby="register-heading">
        <h2 id="register-heading">Register a file</h2>
        <label className="drop">
          <span>Drop files here, or click to choose</span>
          <small>Hashing and signing happen in your browser. The file itself is not uploaded in this local MVP.</small>
          <input type="file" multiple onChange={(e) => onUpload(e.target.files)} />
        </label>
        <div className="row">
          <span>No file handy? Try a demo asset:</span>
          <button onClick={() => register(sampleFile("ai"), "ai-output")}>AI output</button>
          <button onClick={() => register(sampleFile("software"), "software")}>Software artifact</button>
          <button onClick={() => register(sampleFile("json"), "json")}>JSON telemetry</button>
          <button onClick={async () => register(await syntheticPentacamDemo(), "image")}>Synthetic Pentacam-style image</button>
        </div>
      </section>

      <section aria-labelledby="registry-heading">
        <h2 id="registry-heading">Asset registry ({evidences.length})</h2>
        {evidences.length === 0 ? (
          <p className="muted">Nothing registered yet in this browser.</p>
        ) : (
          <ul className="assets">
            {evidences.map((evidence) => {
              const m = evidence.manifest.payload;
              return (
                <li key={m.assetId}>
                  <button
                    className={selected?.manifest.payload.assetId === m.assetId ? "asset selected" : "asset"}
                    onClick={() => setSelectedId(m.assetId)}
                  >
                    <strong>{m.name}</strong>
                    <span>{m.kind} · {m.sizeBytes} bytes · {evidence.events.length} event(s)</span>
                    <code>SHA-256 {short(m.sha256, 32)}</code>
                  </button>
                </li>
              );
            })}
          </ul>
        )}

        {selected && (
          <div className="panel">
            <h3>{selected.manifest.payload.name}</h3>
            <dl>
              <div><dt>Asset ID</dt><dd><code>{selected.manifest.payload.assetId}</code></dd></div>
              <div><dt>Fingerprint</dt><dd><code>{selected.manifest.payload.sha256}</code></dd></div>
              <div><dt>Merkle root</dt><dd><code>{selected.checkpoint.payload.merkleRoot}</code></dd></div>
              <div><dt>Registered</dt><dd>{new Date(selected.manifest.payload.registeredAt).toLocaleString()}</dd></div>
            </dl>
            <h4>Provenance</h4>
            <ol>
              {selected.events.map((event) => (
                <li key={event.payload.seq}>
                  <strong>{event.payload.type}</strong> — {event.payload.detail}{" "}
                  <span className="muted">({new Date(event.payload.at).toLocaleString()})</span>
                </li>
              ))}
            </ol>
            <div className="row">
              <input
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Transfer / custody note, e.g. Transferred to QA review"
                aria-label="Provenance note"
              />
              <button
                onClick={async () => {
                  await updateSelected(
                    await appendEvent(selected, "transferred", note || "Custody transferred"),
                    "Signed transfer event appended; Merkle checkpoint re-signed.",
                  );
                  setNote("");
                }}
              >
                Record transfer
              </button>
              <button
                onClick={() =>
                  download(`${selected.manifest.payload.name}.trustline-evidence.json`, JSON.stringify(selected, null, 2))
                }
              >
                Export evidence JSON
              </button>
            </div>
          </div>
        )}
      </section>

      <section aria-labelledby="verify-heading">
        <h2 id="verify-heading">Verify evidence independently</h2>
        <p className="muted">
          Take the original file and its exported <code>trustline-evidence.json</code> to any
          computer. Verification needs only the evidence, the file, and Web Crypto — or the
          offline CLI in <code>scripts/verify-evidence.mjs</code>.
        </p>
        <div className="row">
          <label>
            Evidence JSON{" "}
            <input
              type="file"
              accept="application/json"
              onChange={async (e) => {
                const file = e.target.files?.[0];
                if (file) verifyEvidenceRef.current = JSON.parse(await file.text()) as Evidence;
              }}
            />
          </label>
          <label>
            Original file{" "}
            <input
              type="file"
              onChange={async (e) => {
                const file = e.target.files?.[0];
                if (file) verifyFileRef.current = await file.arrayBuffer();
              }}
            />
          </label>
          <button onClick={runIndependentVerify}>Verify offline in browser</button>
        </div>
        {checks.length > 0 && <CheckList checks={checks} />}
      </section>

      <section aria-labelledby="attack-heading">
        <h2 id="attack-heading">Attack Lab</h2>
        <p className="muted">Four interactive attacks, run against a copy of the selected asset. Every one should fail verification.</p>
        <div className="attacks">
          {ATTACKS.map((attack) => (
            <article key={attack.id}>
              <h3>{attack.title}</h3>
              <p>{attack.description}</p>
              <button onClick={() => runAttack(attack.id)}>Simulate attack</button>
            </article>
          ))}
        </div>
        {attackChecks.length > 0 && (
          <>
            <h3>{attackTitle} — verification result</h3>
            <CheckList checks={attackChecks} />
          </>
        )}
      </section>

      <footer>
        <p>
          Built for the AWS Amplify Your Ideas Competition (#commercial-potential).
          Local MVP: evidence is stored in this browser; Amplify Gen 3 auth, PostgreSQL
          persistence and organisation isolation are defined in <code>migrations/</code> and
          wired in the next phase. A non-extractable browser key is not hardware-backed —
          see <code>docs/THREAT_MODEL.md</code>.
        </p>
      </footer>
    </main>
  );
}

function CheckList({ checks }: { checks: CheckResult[] }) {
  const allOk = checks.every((c) => c.ok);
  return (
    <div className={allOk ? "checks ok" : "checks fail"}>
      <p><strong>{allOk ? "✓ All checks passed" : "✗ Verification failed — tampering detected"}</strong></p>
      <ul>
        {checks.map((check) => (
          <li key={check.name}>
            <span aria-hidden>{check.ok ? "✓" : "✗"}</span> <strong>{check.name}</strong>{" "}
            <span className="muted">{check.detail}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
