import { useEffect, useMemo, useState } from 'react';
import {
  SEVERITY_LABELS,
  SEVERITY_ORDER,
  categoryLabel,
  indicatorLabel,
  sourceLabel,
  type Finding,
  type RiskLevel,
  type ScanReport,
  type Severity,
} from '../types';
import { HOOK_DESCRIPTIONS } from '../types';
import { ExportButtons } from './ExportButtons';
import {
  AlertIcon,
  CheckCircleIcon,
  InfoIcon,
  LockIcon,
  SearchIcon,
  ShieldIcon,
  TerminalIcon,
} from './Icons';

type SeverityFilter = 'all' | Severity;

const RISK_DECISION_CLASS: Record<RiskLevel, string> = {
  clean: 'tone-clean',
  low: 'tone-low',
  medium: 'tone-medium',
  high: 'tone-high',
  critical: 'tone-critical',
};

export function Results({ report }: { report: ScanReport }) {
  return (
    <div className="results" aria-live="polite">
      <RiskCard report={report} />
      <FindingsSection report={report} />
      <DependenciesSection report={report} />
      {report.scripts.length > 0 && <ScriptsSection report={report} />}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Risk skoru kartı                                                            */
/* -------------------------------------------------------------------------- */

function RiskCard({ report }: { report: ScanReport }) {
  const tone = RISK_DECISION_CLASS[report.risk_level] ?? 'tone-clean';
  const score = Math.max(0, Math.min(100, report.risk_score));
  const decisionClass =
    report.decision === 'pass'
      ? 'decision-pass'
      : report.decision === 'review'
        ? 'decision-review'
        : 'decision-block';

  return (
    <section className={`risk-card ${tone}`} aria-labelledby="risk-title">
      <div className="risk-main">
        <div className="risk-gauge" role="img" aria-label={`Risk skoru: ${score} / 100, seviye: ${report.risk_label}`}>
          <RiskRing score={score} level={report.risk_level} />
          <div className="risk-gauge-center">
            <span className="risk-score">{score}</span>
            <span className="risk-score-max">/ 100</span>
          </div>
        </div>

        <div className="risk-copy">
          <div className="risk-topline">
            <span className="file-chip">
              <ShieldIcon size={15} />
              {report.filename}
            </span>
            <span className="tag">{report.manifest_label}</span>
            <span className="tag tag-eco">{report.ecosystem === 'pypi' ? 'PyPI' : 'npm'}</span>
          </div>
          <h2 id="risk-title" className="risk-heading">
            Risk skoru{' '}
            <span className={`risk-level-text level-${report.risk_level}`}>{report.risk_label}</span>
          </h2>
          <p className="risk-summary">{report.summary}</p>

          <div className="risk-badges">
            <span className={`decision-badge ${decisionClass}`}>
              {report.decision === 'pass' ? (
                <CheckCircleIcon size={16} />
              ) : (
                <AlertIcon size={16} />
              )}
              Karar: {report.decision_label}
            </span>
            <span className="stat-inline">
              <strong>{report.total_dependencies}</strong> bağımlılık
            </span>
            <span className="stat-inline">
              <strong>{report.total_findings}</strong> bulgu
            </span>
          </div>
        </div>
      </div>

      <div className="severity-strip" aria-label="Şiddet dağılımı">
        {SEVERITY_ORDER.filter((severity) => severity !== 'info' || report.severity_counts.info > 0).map(
          (severity) => (
            <div className={`severity-stat sev-${severity}`} key={severity}>
              <span className={`sev-dot sev-dot-${severity}`} aria-hidden="true" />
              <span className="severity-stat-label">{SEVERITY_LABELS[severity]}</span>
              <span className="severity-stat-count">{report.severity_counts[severity] ?? 0}</span>
            </div>
          ),
        )}

        {report.score_breakdown.length > 0 && (
          <details className="score-details">
            <summary>Skor katkısını gör</summary>
            <ul>
              {report.score_breakdown.map((item) => (
                <li key={item.code}>
                  <code>{item.code}</code>
                  <span>
                    {item.count} × {SEVERITY_LABELS[item.severity]} · {item.points.toLocaleString('tr-TR', { maximumFractionDigits: 2 })} puan
                  </span>
                </li>
              ))}
            </ul>
          </details>
        )}
      </div>

      <ExportButtons report={report} />
    </section>
  );
}

function RiskRing({ score, level }: { score: number; level: RiskLevel }) {
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const filled = (score / 100) * circumference;
  return (
    <svg className={`risk-ring ring-${level}`} viewBox="0 0 128 128" aria-hidden="true" focusable="false">
      <circle className="ring-track" cx="64" cy="64" r={radius} />
      <circle
        className="ring-value"
        cx="64"
        cy="64"
        r={radius}
        strokeDasharray={`${filled} ${circumference - filled}`}
        strokeDashoffset="0"
        transform="rotate(-90 64 64)"
      />
    </svg>
  );
}

/* -------------------------------------------------------------------------- */
/* Bulgular                                                                    */
/* -------------------------------------------------------------------------- */

function FindingsSection({ report }: { report: ScanReport }) {
  const [filter, setFilter] = useState<SeverityFilter>('all');

  useEffect(() => {
    setFilter('all');
  }, [report]);

  const availableSeverities = useMemo(
    () => SEVERITY_ORDER.filter((severity) => (report.severity_counts[severity] ?? 0) > 0),
    [report],
  );

  const visibleFindings = useMemo(
    () =>
      filter === 'all'
        ? report.findings
        : report.findings.filter((finding) => finding.severity === filter),
    [filter, report.findings],
  );

  return (
    <section className="panel" id="bulgular" aria-labelledby="findings-title">
      <div className="panel-head">
        <div>
          <p className="eyebrow">Statik analiz</p>
          <h2 id="findings-title">
            Bulgular <span className="count-badge">{report.total_findings}</span>
          </h2>
        </div>
        {report.total_findings > 0 && (
          <div className="filter-row" role="group" aria-label="Şiddete göre filtrele">
            <button
              type="button"
              className={`filter-chip${filter === 'all' ? ' is-active' : ''}`}
              aria-pressed={filter === 'all'}
              onClick={() => setFilter('all')}
            >
              Tümü <span>{report.total_findings}</span>
            </button>
            {availableSeverities.map((severity) => (
              <button
                key={severity}
                type="button"
                className={`filter-chip filter-${severity}${filter === severity ? ' is-active' : ''}`}
                aria-pressed={filter === severity}
                onClick={() => setFilter(severity)}
              >
                {SEVERITY_LABELS[severity]} <span>{report.severity_counts[severity]}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      {report.findings.length === 0 ? (
        <div className="empty-success">
          <span className="empty-success-icon" aria-hidden="true">
            <CheckCircleIcon size={28} />
          </span>
          <div>
            <h3>Herhangi bir risk bulgusu bulunamadı</h3>
            <p>
              {report.total_dependencies > 0
                ? `${report.total_dependencies} bağımlılık kontrol edildi; typosquatting, şüpheli script, sabitlenmemiş sürüm, doğrudan kaynak veya bütünlük sorunu tespit edilmedi.`
                : 'Bu manifestte taranabilir bağımlılık kaydı bulunamadı.'}
            </p>
            <p className="fine-print">
              Bu sonuç statik manifest kurallarına dayanır; paketlerin çalışma zamanı davranışını veya
              bilinen tüm güvenlik açıklarını garanti etmez.
            </p>
          </div>
        </div>
      ) : (
        <>
          <div className="finding-list">
            {visibleFindings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
          {visibleFindings.length === 0 && (
            <p className="empty-note">
              <SearchIcon size={16} /> Bu şiddet seviyesinde bulgu yok.
            </p>
          )}
        </>
      )}
    </section>
  );
}

export function FindingCard({ finding }: { finding: Finding }) {
  return (
    <article className={`finding-card finding-${finding.severity}`} aria-labelledby={`${finding.id}-title`}>
      <div className="finding-head">
        <span className={`sev-badge sev-badge-${finding.severity}`}>
          {SEVERITY_LABELS[finding.severity]}
        </span>
        <h3 id={`${finding.id}-title`} className="finding-title">
          {finding.title}
        </h3>
        <span className="finding-id">{finding.id}</span>
      </div>

      <div className="finding-meta">
        <code className="code-pill">{finding.code}</code>
        <span>{categoryLabel(finding.category)}</span>
        {finding.package && (
          <span>
            Paket: <code>{finding.package}</code>
          </span>
        )}
        <span>
          Konum: {finding.file}
          {finding.line !== null ? `:${finding.line}` : ''}
        </span>
      </div>

      <p className="finding-message">{finding.message}</p>

      {finding.evidence && (
        <div className="evidence-block">
          <span className="evidence-label">Kanıt</span>
          <pre>{finding.evidence}</pre>
        </div>
      )}

      {finding.recommendation && (
        <div className="recommendation">
          <InfoIcon size={17} />
          <p>
            <strong>Öneri:</strong> {finding.recommendation}
          </p>
        </div>
      )}
    </article>
  );
}

/* -------------------------------------------------------------------------- */
/* Bağımlılıklar                                                               */
/* -------------------------------------------------------------------------- */

function DependenciesSection({ report }: { report: ScanReport }) {
  return (
    <section className="panel" id="bagimliliklar" aria-labelledby="deps-title">
      <div className="panel-head">
        <div>
          <p className="eyebrow">Manifest envanteri</p>
          <h2 id="deps-title">
            Bağımlılıklar <span className="count-badge">{report.total_dependencies}</span>
          </h2>
        </div>
        <p className="panel-note">Paket adı, sürüm, kaynak ve en yüksek risk etiketi</p>
      </div>

      {report.dependencies.length === 0 ? (
        <p className="empty-note">
          <InfoIcon size={16} /> Bu manifestten bağımlılık kaydı çıkarılamadı.
        </p>
      ) : (
        <div className="table-wrap">
          <table className="dep-table">
            <caption className="sr-only">Taranan bağımlılıklar ve risk etiketleri</caption>
            <thead>
              <tr>
                <th scope="col">Paket adı</th>
                <th scope="col">Sürüm</th>
                <th scope="col">Kaynak</th>
                <th scope="col">Risk</th>
              </tr>
            </thead>
            <tbody>
              {report.dependencies.map((dep, index) => (
                <tr key={`${dep.name}-${dep.section}-${dep.line ?? index}-${index}`}>
                  <td>
                    <span className="dep-name">{dep.name}</span>
                    <span className="dep-section">{dep.section}</span>
                  </td>
                  <td>
                    <code className="dep-version">{dep.version}</code>
                  </td>
                  <td>
                    <span className={`source-badge source-${dep.source}`}>
                      {sourceLabel(dep.source, dep.source_label)}
                    </span>
                  </td>
                  <td>
                    <span className={`risk-badge risk-${dep.risk}`}>{dep.risk_label}</span>
                    {dep.risk_codes.length > 0 && (
                      <span className="risk-codes">
                        {dep.risk_codes.map((code) => (
                          <code key={code}>{code}</code>
                        ))}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Kurulum script'leri                                                         */
/* -------------------------------------------------------------------------- */

function ScriptsSection({ report }: { report: ScanReport }) {
  const suspiciousCount = report.scripts.filter((script) => script.suspicious).length;
  return (
    <section className="panel" id="scriptler" aria-labelledby="scripts-title">
      <div className="panel-head">
        <div>
          <p className="eyebrow">Yaşam döngüsü kancaları</p>
          <h2 id="scripts-title">
            Kurulum Script’leri <span className="count-badge">{report.scripts.length}</span>
          </h2>
        </div>
        <p className="panel-note">
          Yalnızca önizleme — SafePKG bu komutları <strong>hiçbir zaman çalıştırmaz</strong>.
        </p>
      </div>

      {suspiciousCount > 0 && (
        <div className="script-warning" role="note">
          <AlertIcon size={19} />
          <p>
            <strong>{suspiciousCount} kanca şüpheli.</strong> Kurulum kancaları <code>npm install</code>{' '}
            sırasında otomatik çalışır. Bu paketi kurmadan önce komutları inceleyin; gerekirse{' '}
            <code>--ignore-scripts</code> kullanın.
          </p>
        </div>
      )}

      <div className="script-list">
        {report.scripts.map((script) => (
          <article
            key={script.hook}
            className={`script-card${script.suspicious ? ' is-suspicious' : ''}`}
          >
            <div className="script-head">
              <span className="script-icon" aria-hidden="true">
                <TerminalIcon size={18} />
              </span>
              <div>
                <h3>
                  <code>{script.hook}</code>
                </h3>
                <p>{HOOK_DESCRIPTIONS[script.hook] ?? 'Paket yaşam döngüsü kancası.'}</p>
              </div>
              <span className={`script-status ${script.suspicious ? 'status-danger' : 'status-ok'}`}>
                {script.suspicious ? <AlertIcon size={15} /> : <CheckCircleIcon size={15} />}
                {script.suspicious ? 'Şüpheli' : 'Temiz'}
              </span>
            </div>

            {script.indicators.length > 0 && (
              <div className="indicator-row" aria-label="Tetiklenen belirtiler">
                {script.indicators.map((indicator) => (
                  <span className="indicator-chip" key={indicator}>
                    <LockIcon size={13} />
                    {indicatorLabel(indicator)}
                  </span>
                ))}
              </div>
            )}

            <pre className="script-command">{script.command}</pre>
          </article>
        ))}
      </div>
    </section>
  );
}
