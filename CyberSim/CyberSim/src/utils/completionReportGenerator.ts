import { Scenario } from '@/engine/types';
import { ProgressState } from '@/store/useProgressStore';

/**
 * Generates an educational completion report in Markdown format.
 * Strict non-gamified compliance (no points, no leaderboards per Section 2).
 */
export function generateCompletionReportMarkdown(progress: ProgressState, scenarios: Scenario[]): string {
  const activeScenarios = scenarios.filter((s) => s.id !== 'dummy-demo');
  const total = activeScenarios.length;

  const attacks = progress.completedAttacks.filter((id) => activeScenarios.some((s) => s.id === id));
  const defenses = progress.completedDefenses.filter((id) => activeScenarios.some((s) => s.id === id));
  const quizzes = progress.completedQuizzes.filter((id) => activeScenarios.some((s) => s.id === id));
  const patches = progress.completedPatches;
  const logLabs = progress.completedLogLabs;
  const irScenarios = progress.completedIRScenarios;

  const dateStr = new Date().toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
  });

  const scenarioRows = activeScenarios
    .map((s) => {
      const atk = attacks.includes(s.id) ? '✅ Executed' : '⬜ Pending';
      const def = defenses.includes(s.id) ? '🛡️ Remediated' : '⬜ Pending';
      const qz = quizzes.includes(s.id) ? '🧠 Passed' : '⬜ Pending';
      return `| ${s.title} | ${s.category.toUpperCase()} | ${s.difficulty} | ${atk} | ${def} | ${qz} |`;
    })
    .join('\n');

  return `# CyberSim Cybersecurity Training Completion Report

> **Generated**: ${dateStr}  
> **Simulation Engine**: CyberSim In-Browser Sandbox (100% Client-Side Simulation)  
> **Framework Standard**: PROJECT_SPEC.md (Zero Gamification / Objective Skill Verification)

---

## 📊 Summary Competency Metrics

- **Offensive Attack Simulations Executed**: ${attacks.length} of ${total} (${Math.round((attacks.length / total) * 100)}%)
- **Defensive Remediations Verified**: ${defenses.length} of ${total} (${Math.round((defenses.length / total) * 100)}%)
- **Interactive Knowledge Quizzes Passed**: ${quizzes.length} of ${total} (${Math.round((quizzes.length / total) * 100)}%)
- **Source Code Patching Challenges**: ${patches.length} completed
- **SOC Threat Log Investigations**: ${logLabs.length} completed
- **Incident Response (IR) Containment Workflows**: ${irScenarios.length} completed

---

## 📋 Detailed Lab Completion Matrix

| Laboratory Title | Category | Difficulty | Attack Vector | Defense Remediated | Quiz Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
${scenarioRows}

---

## 🛡️ Defender Arena Practical Challenges

- **Patch-the-Code Challenges**: ${patches.length > 0 ? patches.join(', ') : 'None recorded'}
- **SOC Telemetry & Access Log Labs**: ${logLabs.length > 0 ? logLabs.join(', ') : 'None recorded'}
- **Incident Response Containment Scenarios**: ${irScenarios.length > 0 ? irScenarios.join(', ') : 'None recorded'}

---
### 🔒 Ethical Simulation Verification Notice
*All scenarios, payloads, and defense validations were executed exclusively within an isolated client-side browser simulator. No live network traffic was generated and no real malicious binaries were utilized.*
`;
}

/**
 * Downloads the Markdown completion report to the user's filesystem.
 */
export function downloadCompletionReport(progress: ProgressState, scenarios: Scenario[]): void {
  const md = generateCompletionReportMarkdown(progress, scenarios);
  const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `cybersim-completion-report-${new Date().toISOString().slice(0, 10)}.md`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
