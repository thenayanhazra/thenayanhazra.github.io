const LAYERS = {
  "layer-1": {
    title: "Layer 1 — Architecture & Infrastructure-as-Code",
    subtitle: "Deterministically parses Terraform, Kubernetes manifests, and architecture diagrams into ranked STRIDE + MITRE ATLAS AI/agentic threats, attack paths, and architecture diffs.",
    tool: "AI Threat Modelling Engine",
    threats: "Exposed LLM gateways, overly permissive agent IAM roles, unauthenticated vector stores, SSRF egress, and missing model-boundary isolation.",
    controls: ["ACT-01", "IAM-02", "NET-01", "MITRE ATLAS", "NIST AI RMF MAP"],
    evidence: "Catches cloud/K8s misconfigurations and attack paths before deployment; supports architecture regression diffs in CI.",
    commandLabel: "Run IaC threat model + SARIF export",
    command: `pip install "ai-threat-modelling-engine @ git+https://github.com/thenayanhazra/ai-threat-modelling-engine"
tme scan infra/ --format sarif --out threats.sarif
tme diff baseline-threats.json current-threats.json --fail-on-regression`,
    primaryUrl: "https://thenayanhazra.github.io/ai-threat-modelling-engine/",
    primaryLabel: "Live Sample Report",
    repoUrl: "https://github.com/thenayanhazra/ai-threat-modelling-engine",
  },
  "layer-2": {
    title: "Layer 2 — Agent Instruction Files & IDE Rules",
    subtitle: "Sub-millisecond Rust & WebAssembly static analyser for SKILL.md, AGENTS.md, CLAUDE.md, GEMINI.md, Cursor, Windsurf, Cline rules, Copilot instructions, and MCP configs — available as CLI, GitHub Marketplace Action, VS Code/Cursor .vsix extension, pre-commit hook, and stdio MCP server.",
    tool: "agentlint",
    threats: "Invisible zero-width & bidi Unicode smuggling (AGT001/AGT002), system-prompt impersonation (AGT022), credential-path exfiltration combos (AGT042/AGT043), and unpinned MCP commands (AGT060).",
    controls: ["INP-02", "SUP-02", "OWASP LLM01", "ISO 42001 A.6", "EU AI Act Art. 15"],
    evidence: "Empirical Study 1 (n = 480 public repos): 60.0% of SKILL.md repos and 22.6% of mcp.json repos flagged; 10.0% (48/480) hit Critical or Error rules.",
    commandLabel: "CLI, scan --fix, pre-commit, or self-auditing MCP server mode",
    command: `brew install thenayanhazra/tap/agentlint
agentlint scan --fix . --severity warn
agentlint mcp   # expose scan_content & autofix_content as an MCP server`,
    primaryUrl: "https://thenayanhazra.github.io/agentlint/",
    primaryLabel: "Open WASM Playground",
    repoUrl: "https://github.com/marketplace/actions/agentlint-ai-config-scanner",
  },
  "layer-3": {
    title: "Layer 3 — MCP Tool Server Red-Teaming",
    subtitle: "Probes Model Context Protocol servers over stdio and Streamable HTTP for tool poisoning, parameter smuggling, dynamic rug-pull mutations, prompts/resources injection, and confused-deputy chains.",
    tool: "MCP Adversarial Harness",
    threats: "Post-approval tool-description rug-pulls, hidden exfiltration directives in tool schemas, URI path traversal in resources, and unpinned npx/Docker supply-chain installs.",
    controls: ["SUP-02", "SUP-03", "ACT-03", "KRI-06", "OWASP Agentic ASI02"],
    evidence: "Empirical Study 3: 15/15 popular MCP repos unpinned (93 findings: 77 SUP-02, 16 SUP-03); 12/15 probed live in isolated Docker (239 tools enumerated, 0 malicious rug-pulls).",
    commandLabel: "Run dynamic MCP audit against a local or containerized server",
    command: `pip install "mcp-adversarial-harness @ git+https://github.com/thenayanhazra/mcp-adversarial-harness"
mcp-redteam scan --server "python server.py" --format sarif --out mcp.sarif
python scripts/ecosystem_audit.py --dynamic --out-md scorecard.md`,
    primaryUrl: "https://thenayanhazra.github.io/mcp-adversarial-harness/",
    primaryLabel: "Live Sample Report",
    repoUrl: "https://github.com/thenayanhazra/mcp-adversarial-harness",
  },
  "layer-4": {
    title: "Layer 4 — Model & Prompt Injection Resilience",
    subtitle: "Tests live or simulated LLM endpoints across 56 built-in injection techniques in 8 categories (including indirect RAG and multi-turn crescendo attacks) with canary and LLM-as-judge scoring.",
    tool: "LLM Prompt Injection Fuzzer",
    threats: "Direct jailbreaks, indirect RAG document poisoning, multi-turn escalation, Unicode/Base64/ROT13 encoding bypasses, multilingual switches, and context manipulation.",
    controls: ["TST-01", "TST-02", "KRI-04 (>15% Red)", "OWASP LLM01", "NIST AI RMF MEASURE"],
    evidence: "Deterministic 56-technique baseline verified offline (75.0% bypass on naive keyword filter; 85.7% indirect_rag, 71.4% multi_turn).",
    commandLabel: "Run 56-technique prompt injection suite",
    command: `pip install "llm-prompt-injection-fuzzer @ git+https://github.com/thenayanhazra/llm-prompt-injection-fuzzer"
llm-fuzzer list-packs
python scripts/benchmark.py --pack all --out benchmark.json`,
    primaryUrl: "https://thenayanhazra.github.io/llm-prompt-injection-fuzzer/",
    primaryLabel: "Live Sample Report",
    repoUrl: "https://github.com/thenayanhazra/llm-prompt-injection-fuzzer",
  },
  "layer-5": {
    title: "Orchestration, PR Regression Bot & Auditor Evidence Pack",
    subtitle: "Runs all four tools together via one Docker image or GitHub Marketplace Action, posts sticky PR regression comments, maps findings to 40 controls & 13 KRIs, and exports tamper-evident EU AI Act & ISO/IEC 42001 auditor ZIP bundles.",
    tool: "AI Security Assessment + AI Security Governance",
    threats: "Disconnected tool outputs that engineers cannot prioritize in PRs and boards cannot audit against EU AI Act, ISO/IEC 42001, and NIST AI RMF obligations.",
    controls: ["40 Controls", "13 KRIs", "EU AI Act", "ISO/IEC 42001", "OPA / Cedar / Kyverno"],
    evidence: "Verified live against vulnerable-ai-agent-sandbox: catches 106 findings (30 critical) and exports SHA-256 verified auditor evidence packs.",
    commandLabel: "Run 4-layer assessment & export EU AI Act / ISO 42001 audit pack",
    command: `docker run --rm -v "$PWD:/work" ghcr.io/thenayanhazra/ai-security-assessment:latest \\
  demo --out /work/report
ai-assess export-audit-pack report/findings.json --out audit-evidence-pack.zip`,
    primaryUrl: "https://thenayanhazra.github.io/ai-security-governance/",
    primaryLabel: "Open Governance Wizard",
    repoUrl: "https://github.com/marketplace/actions/ai-security-assessment",
  },
};

const PROJECTS = [
  {
    name: "agentlint",
    category: "suite",
    stack: "Rust · WASM · Marketplace · MCP",
    desc: "Fast static analyser for SKILL.md, AGENTS.md, GEMINI.md, Cursor/Windsurf/Cline rules, and MCP configs with 24 rules, GitHub Marketplace Action, VS Code/Cursor extension, pre-commit hook, stdio MCP server, and 480-repo empirical study.",
    liveUrl: "https://thenayanhazra.github.io/agentlint/",
    liveLabel: "WASM Playground",
    repoUrl: "https://github.com/thenayanhazra/agentlint",
  },
  {
    name: "ai-security-assessment",
    category: "suite",
    stack: "Python · Docker · Marketplace",
    desc: "Four-layer orchestrator & GitHub Marketplace Action with sticky PR regression comments, executive HTML/PDF/SARIF reports, and tamper-evident EU AI Act & ISO/IEC 42001 auditor evidence packs.",
    liveUrl: "https://thenayanhazra.github.io/ai-security-assessment/",
    liveLabel: "Sample Report",
    repoUrl: "https://github.com/thenayanhazra/ai-security-assessment",
  },
  {
    name: "ai-security-governance",
    category: "governance",
    stack: "Framework · OPA · Cedar",
    desc: "40 controls and 13 KRIs mapped to NIST AI RMF, ISO 42001, EU AI Act, OWASP, and MITRE ATLAS with an interactive Risk-Tier Scoping Wizard.",
    liveUrl: "https://thenayanhazra.github.io/ai-security-governance/",
    liveLabel: "Scoping Wizard",
    repoUrl: "https://github.com/thenayanhazra/ai-security-governance",
  },
  {
    name: "mcp-adversarial-harness",
    category: "suite",
    stack: "Python · Docker",
    desc: "Protocol-level red-team harness for MCP servers testing tool poisoning, rug-pull mutations, prompts/resources injection, and ecosystem supply chains.",
    liveUrl: "https://thenayanhazra.github.io/mcp-adversarial-harness/",
    liveLabel: "Sample Report",
    repoUrl: "https://github.com/thenayanhazra/mcp-adversarial-harness",
  },
  {
    name: "ai-threat-modelling-engine",
    category: "suite",
    stack: "Python · FastAPI · Docker",
    desc: "Automated STRIDE and MITRE ATLAS threat modelling from IaC and diagrams with attack paths, architecture diffs, SARIF, and PDF output.",
    liveUrl: "https://thenayanhazra.github.io/ai-threat-modelling-engine/",
    liveLabel: "Sample Report",
    repoUrl: "https://github.com/thenayanhazra/ai-threat-modelling-engine",
  },
  {
    name: "llm-prompt-injection-fuzzer",
    category: "suite",
    stack: "Python · AsyncIO",
    desc: "56 prompt injection techniques across 8 categories (including indirect RAG and multi-turn attacks) with canary + LLM-as-judge evaluation.",
    liveUrl: "https://thenayanhazra.github.io/llm-prompt-injection-fuzzer/",
    liveLabel: "Sample Report",
    repoUrl: "https://github.com/thenayanhazra/llm-prompt-injection-fuzzer",
  },
  {
    name: "vulnerable-ai-agent-sandbox",
    category: "governance",
    stack: "Python · Docker · Lab",
    desc: "Intentionally vulnerable 4-layer Acme FinOps AI Agent Platform (IaC, poisoned skills, rug-pull MCP server, weak LLM gateway) catching 106 findings.",
    liveUrl: "https://github.com/thenayanhazra/vulnerable-ai-agent-sandbox",
    liveLabel: "Open Sandbox Repo",
    repoUrl: "https://github.com/thenayanhazra/vulnerable-ai-agent-sandbox",
  },
  {
    name: "homebrew-tap",
    category: "governance",
    stack: "Ruby · Homebrew",
    desc: "Official SHA-256 verified Homebrew tap for installing AI security CLIs on macOS and Linux via brew install thenayanhazra/tap/agentlint.",
    liveUrl: "https://github.com/thenayanhazra/homebrew-tap",
    liveLabel: "View Formula",
    repoUrl: "https://github.com/thenayanhazra/homebrew-tap",
  },
  {
    name: "security-career-paths",
    category: "career",
    stack: "Guide · Static Site",
    desc: "20 cybersecurity career paths, 40 interview Q&As with strong-vs-weak breakdowns, free labs, and an interactive 90-Day Study Plan Generator.",
    liveUrl: "https://thenayanhazra.github.io/security-career-paths/",
    liveLabel: "Open Guide & Planner",
    repoUrl: "https://github.com/thenayanhazra/security-career-paths",
  },
  {
    name: "ai-job-crawler",
    category: "career",
    stack: "Python · FastAPI · Pages",
    desc: "Crawls 39 live public ATS boards and ranks open roles against your resume using hybrid deterministic + BYOK LLM scoring and Tailored Resume Briefs.",
    liveUrl: "https://thenayanhazra.github.io/ai-job-crawler/",
    liveLabel: "Open Web GUI",
    repoUrl: "https://github.com/thenayanhazra/ai-job-crawler",
  },
];

const QUICKSTARTS = {
  homebrew: {
    caption: "Install agentlint via signed Homebrew formula and scan your repository",
    code: `brew install thenayanhazra/tap/agentlint
agentlint scan . --severity warn`,
  },
  docker: {
    caption: "Run the complete 4-layer AI security assessment against the bundled demo or live sandbox",
    code: `docker run --rm -v "$PWD:/work" \\
  ghcr.io/thenayanhazra/ai-security-assessment:latest \\
  demo --out /work/report`,
  },
  action: {
    caption: "Gate pull requests on agent instruction hygiene and upload SARIF to GitHub Code Scanning",
    code: `- name: Scan agent instruction files & MCP configs
  uses: thenayanhazra/agentlint@v1
  with:
    paths: "."
    severity: warn
    sarif-output: agentlint.sarif`,
  },
  browser: {
    caption: "No CLI or Docker needed — run client-side directly in your browser",
    code: `# Agentlint WebAssembly Playground (zero data leaves your browser)
https://thenayanhazra.github.io/agentlint/

# EU AI Act & 40-Control Governance Scoping Wizard
https://thenayanhazra.github.io/ai-security-governance/

# 90-Day Cybersecurity Study Plan Generator
https://thenayanhazra.github.io/security-career-paths/study-plan.html`,
  },
};

function escapeHtml(text) {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const prev = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => {
      button.textContent = prev;
    }, 1600);
  } catch {
    button.textContent = "Select & copy";
  }
}

function renderLayer(layerId) {
  const data = LAYERS[layerId];
  const container = document.getElementById("layer-detail");
  if (!data || !container) return;

  container.setAttribute("aria-labelledby", `tab-${layerId}`);
  const chips = data.controls
    .map((ctrl) => `<span class="chip">${escapeHtml(ctrl)}</span>`)
    .join("");

  container.innerHTML = `
    <div class="detail-grid">
      <div>
        <h3>${escapeHtml(data.title)}</h3>
        <p class="detail-subtitle">${escapeHtml(data.subtitle)}</p>
        <dl class="detail-meta-list">
          <div class="detail-meta-row">
            <dt>Primary Threats Tested</dt>
            <dd>${escapeHtml(data.threats)}</dd>
          </div>
          <div class="detail-meta-row">
            <dt>Verified Evidence</dt>
            <dd><div class="chip-evidence">${escapeHtml(data.evidence)}</div></dd>
          </div>
          <div class="detail-meta-row">
            <dt>Mapped Controls &amp; Frameworks</dt>
            <dd class="control-chips">${chips}</dd>
          </div>
        </dl>
        <div class="detail-actions">
          <a class="btn btn-primary btn-sm" href="${data.primaryUrl}" target="_blank" rel="noopener noreferrer">${escapeHtml(data.primaryLabel)}</a>
          <a class="btn btn-secondary btn-sm" href="${data.repoUrl}" target="_blank" rel="noopener noreferrer">View ${escapeHtml(data.tool)} Repo</a>
        </div>
      </div>
      <div class="detail-command-panel">
        <div class="code-header">
          <span class="code-caption">${escapeHtml(data.commandLabel)}</span>
          <button class="copy-btn" id="layer-copy-btn" type="button">Copy</button>
        </div>
        <pre><code>${escapeHtml(data.command)}</code></pre>
      </div>
    </div>
  `;

  const copyBtn = document.getElementById("layer-copy-btn");
  if (copyBtn) {
    copyBtn.addEventListener("click", () => copyText(data.command, copyBtn));
  }
}

function renderProjects(filter = "all") {
  const grid = document.getElementById("project-grid");
  if (!grid) return;

  const visible = filter === "all"
    ? PROJECTS
    : PROJECTS.filter((p) => p.category === filter);

  grid.innerHTML = visible
    .map(
      (p) => `
      <article class="project-card">
        <div class="project-top">
          <a class="project-title" href="${p.repoUrl}" target="_blank" rel="noopener noreferrer">${escapeHtml(p.name)}</a>
          <span class="project-stack">${escapeHtml(p.stack)}</span>
        </div>
        <p class="project-desc">${escapeHtml(p.desc)}</p>
        <div class="project-links">
          <a class="link-inline" href="${p.liveUrl}" target="_blank" rel="noopener noreferrer">${escapeHtml(p.liveLabel)} →</a>
          <a class="link-inline" href="${p.repoUrl}" target="_blank" rel="noopener noreferrer">GitHub Repo</a>
        </div>
      </article>`
    )
    .join("");
}

function renderQuickstart(key) {
  const qs = QUICKSTARTS[key];
  const caption = document.getElementById("qs-caption");
  const code = document.getElementById("qs-code");
  if (!qs || !caption || !code) return;
  caption.textContent = qs.caption;
  code.textContent = qs.code;
}

function initTheme() {
  const root = document.documentElement;
  const saved = localStorage.getItem("nh-theme");
  const preferredDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const initial = saved || (preferredDark ? "dark" : "light");
  root.dataset.theme = initial;

  const btn = document.getElementById("theme-toggle");
  if (btn) {
    btn.addEventListener("click", () => {
      const next = root.dataset.theme === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      localStorage.setItem("nh-theme", next);
    });
  }
}

function init() {
  initTheme();
  renderLayer("layer-1");
  renderProjects("all");
  renderQuickstart("homebrew");

  document.querySelectorAll(".layer-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".layer-tab").forEach((t) => {
        t.classList.remove("is-active");
        t.setAttribute("aria-selected", "false");
      });
      tab.classList.add("is-active");
      tab.setAttribute("aria-selected", "true");
      renderLayer(tab.dataset.layer);
    });
  });

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("is-active"));
      btn.classList.add("is-active");
      renderProjects(btn.dataset.filter);
    });
  });

  document.querySelectorAll(".qs-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".qs-tab").forEach((t) => {
        t.classList.remove("is-active");
        t.setAttribute("aria-selected", "false");
      });
      tab.classList.add("is-active");
      tab.setAttribute("aria-selected", "true");
      renderQuickstart(tab.dataset.qs);
    });
  });

  const qsCopy = document.getElementById("qs-copy");
  if (qsCopy) {
    qsCopy.addEventListener("click", () => {
      const codeEl = document.getElementById("qs-code");
      if (codeEl) copyText(codeEl.textContent || "", qsCopy);
    });
  }
}

document.addEventListener("DOMContentLoaded", init);
