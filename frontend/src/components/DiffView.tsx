import { useEffect, useRef, useState, type ChangeEvent } from 'react';
import { diffManifests, formatBytes, type DiffSource } from '../api';
import { MAX_UPLOAD_BYTES, type DiffPackage, type ReportDiff, type SampleInfo } from '../types';
import { FindingCard } from './Results';
import {
  AlertIcon,
  ArrowIcon,
  CheckCircleIcon,
  FileIcon,
  InfoIcon,
  LayersIcon,
  RefreshIcon,
  ShieldIcon,
  UploadIcon,
} from './Icons';

interface DiffViewProps {
  samples: SampleInfo[];
  samplesLoading: boolean;
  samplesError: string | null;
  onReloadSamples: () => void;
}

type SideKey = 'old' | 'new';

interface SideState {
  sample: string;
  file: File | null;
}

interface SideMeta {
  key: SideKey;
  title: string;
  badge: string;
  hint: string;
}

const SIDES: SideMeta[] = [
  {
    key: 'old',
    title: 'Eski manifest',
    badge: 'Referans',
    hint: 'Karşılaştırmanın başlangıç noktası (ör. ana daldaki mevcut manifest).',
  },
  {
    key: 'new',
    title: 'Yeni manifest',
    badge: 'Aday',
    hint: 'Değişikliklerin uygulandığı manifest (ör. pull request içindeki sürüm).',
  },
];

type ListMode = 'added' | 'removed' | 'changed';

/**
 * "Karşılaştır (Diff)" görünümü.
 * İki manifest (sentetik örnek veya yerel dosya) seçilir; sunucuya multipart
 * olarak gönderilir, sonuçlar Türkçe ve sade biçimde gösterilir. Dosyalar
 * yalnızca bellekte işlenir; hiçbir içerik HTML olarak yorumlanmaz.
 */
export function DiffView({ samples, samplesLoading, samplesError, onReloadSamples }: DiffViewProps) {
  const [sides, setSides] = useState<Record<SideKey, SideState>>({
    old: { sample: '', file: null },
    new: { sample: '', file: null },
  });
  const [diff, setDiff] = useState<ReportDiff | null>(null);
  const [diffKey, setDiffKey] = useState(0);
  const [loading, setLoading] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [requestError, setRequestError] = useState<string | null>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  const initialized = useRef(false);

  useEffect(() => {
    if (initialized.current || samples.length === 0) {
      return;
    }
    initialized.current = true;
    const first = samples[0];
    const last = samples[samples.length - 1];
    setSides({
      old: { sample: first.name, file: null },
      new: { sample: last.name, file: null },
    });
  }, [samples]);

  useEffect(() => {
    if (!diff || !resultRef.current) {
      return;
    }
    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    resultRef.current.scrollIntoView({
      behavior: reduceMotion ? 'auto' : 'smooth',
      block: 'start',
    });
  }, [diff, diffKey]);

  function pickSample(side: SideKey, sample: string) {
    setLocalError(null);
    setSides((previous) => ({
      ...previous,
      [side]: { sample, file: null },
    }));
  }

  function pickFile(side: SideKey, file: File | undefined | null) {
    if (!file) {
      return;
    }
    setLocalError(null);
    if (file.size > MAX_UPLOAD_BYTES) {
      setLocalError(
        `"${file.name}" dosyası ${formatBytes(file.size)} boyutunda. Her manifest için yükleme sınırı 10 MB'tır.`,
      );
      return;
    }
    if (file.size === 0) {
      setLocalError(`"${file.name}" dosyası boş. Lütfen geçerli bir manifest seçin.`);
      return;
    }
    setSides((previous) => ({
      ...previous,
      [side]: { sample: '', file },
    }));
  }

  function swapSides() {
    setLocalError(null);
    setSides((previous) => ({ old: previous.new, new: previous.old }));
  }

  function sourceFor(side: SideKey): DiffSource | null {
    const state = sides[side];
    if (state.file) {
      return { kind: 'file', file: state.file };
    }
    if (state.sample) {
      return { kind: 'sample', name: state.sample };
    }
    return null;
  }

  function chosenLabel(side: SideKey): string {
    const state = sides[side];
    if (state.file) {
      return `${state.file.name} (${formatBytes(state.file.size)})`;
    }
    const info = samples.find((sample) => sample.name === state.sample);
    return info ? `${info.title} (${info.name})` : 'Henüz seçilmedi';
  }

  async function handleCompare() {
    if (loading) {
      return;
    }
    const oldSource = sourceFor('old');
    const newSource = sourceFor('new');
    setLocalError(null);
    if (!oldSource || !newSource) {
      const missing = !oldSource && !newSource ? 'eski ve yeni manifest' : !oldSource ? 'eski manifest' : 'yeni manifest';
      setLocalError(`Karşılaştırmak için ${missing} seçin (bir sentetik örnek ya da kendi dosyanız).`);
      return;
    }
    setLoading(true);
    setRequestError(null);
    try {
      const result = await diffManifests(oldSource, newSource);
      setDiff(result);
      setDiffKey((value) => value + 1);
    } catch (caught) {
      setRequestError(
        caught instanceof Error
          ? caught.message
          : 'Karşılaştırma sırasında beklenmeyen bir hata oluştu. Lütfen tekrar deneyin.',
      );
    } finally {
      setLoading(false);
    }
  }

  const oldMissing = sourceFor('old') === null;
  const newMissing = sourceFor('new') === null;

  return (
    <section className="diff" aria-labelledby="diff-title">
      <div className="scanner-card diff-card">
        <div className="diff-head">
          <div>
            <p className="eyebrow">Manifest karşılaştırma</p>
            <h2 id="diff-title">İki manifest arasındaki farkı görün</h2>
            <p className="diff-lead">
              Eski ve yeni manifesti seçin. Yalnızca eklenen, kaldırılan ve sürümü değişen paketler; risk
              skoru farkı ve yeni ortaya çıkan bulgular listelenir. Dosyalar yalnızca bellekte işlenir.
            </p>
          </div>
          <div className="limit-pill" title="Her manifest için üst sınır">
            <LayersIcon size={16} />
            <span>Her taraf en fazla 10 MB</span>
          </div>
        </div>

        <div className="diff-picker-grid">
          {SIDES.map((meta) => (
            <SideCard
              key={meta.key}
              meta={meta}
              state={sides[meta.key]}
              samples={samples}
              samplesLoading={samplesLoading}
              loading={loading}
              chosen={chosenLabel(meta.key)}
              onPickSample={(name) => pickSample(meta.key, name)}
              onPickFile={(file) => pickFile(meta.key, file)}
            />
          ))}
        </div>

        {samplesError && (
          <div className="sample-error diff-sample-error" role="alert">
            <AlertIcon size={18} />
            <div>
              <strong>Sentetik örnekler yüklenemedi.</strong>
              <p>{samplesError} Yine de kendi dosyalarınızı seçebilirsiniz.</p>
            </div>
            <button type="button" className="btn btn-small" onClick={onReloadSamples}>
              <RefreshIcon size={15} />
              Yeniden dene
            </button>
          </div>
        )}

        <div className="diff-controls">
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleCompare()}
            disabled={loading}
          >
            <LayersIcon size={17} />
            {loading ? 'Karşılaştırılıyor…' : 'Karşılaştır'}
          </button>
          <button type="button" className="btn btn-ghost" onClick={swapSides} disabled={loading}>
            <RefreshIcon size={16} />
            Yönü değiştir
          </button>
          {(oldMissing || newMissing) && (
            <span className="diff-missing-note">
              <InfoIcon size={15} />
              {oldMissing && newMissing
                ? 'Henüz iki manifest de seçilmedi.'
                : oldMissing
                  ? 'Eski manifest seçilmedi.'
                  : 'Yeni manifest seçilmedi.'}
            </span>
          )}
        </div>

        {localError && (
          <p className="inline-error" role="alert">
            <AlertIcon size={17} />
            {localError}
          </p>
        )}

        {requestError && (
          <div className="error-banner diff-error" role="alert">
            <AlertIcon size={20} />
            <div>
              <strong>Karşılaştırma tamamlanamadı.</strong>
              <p>{requestError}</p>
            </div>
            <button
              type="button"
              className="banner-close"
              aria-label="Hata mesajını kapat"
              onClick={() => setRequestError(null)}
            >
              Kapat
            </button>
          </div>
        )}

        {loading && (
          <div className="scan-status" role="status" aria-live="polite">
            <span className="spinner" aria-hidden="true" />
            <span>Manifestler karşılaştırılıyor…</span>
          </div>
        )}
      </div>

      <div ref={resultRef} className="results-anchor">
        {diff ? (
          <DiffResults key={diffKey} diff={diff} />
        ) : loading ? null : (
          <DiffHowTo />
        )}
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Kaynak seçim kartı                                                          */
/* -------------------------------------------------------------------------- */

interface SideCardProps {
  meta: SideMeta;
  state: SideState;
  samples: SampleInfo[];
  samplesLoading: boolean;
  loading: boolean;
  chosen: string;
  onPickSample: (name: string) => void;
  onPickFile: (file: File | undefined | null) => void;
}

function SideCard({
  meta,
  state,
  samples,
  samplesLoading,
  loading,
  chosen,
  onPickSample,
  onPickFile,
}: SideCardProps) {
  const selectId = `diff-${meta.key}-sample`;
  const fileInputId = `diff-${meta.key}-file`;
  const activeSample = state.file === null ? state.sample : '';
  const isChosen = state.file !== null || state.sample !== '';

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    onPickFile(event.target.files?.[0]);
    // Aynı dosyanın yeniden seçilebilmesi için girdiyi sıfırla.
    event.target.value = '';
  }

  return (
    <div className={`diff-pick-card diff-pick-${meta.key}${isChosen ? ' is-chosen' : ''}`}>
      <div className="diff-pick-head">
        <span className="diff-pick-icon" aria-hidden="true">
          <FileIcon size={19} />
        </span>
        <div>
          <h3>
            {meta.title} <span className="tag tag-eco">{meta.badge}</span>
          </h3>
          <p>{meta.hint}</p>
        </div>
      </div>

      <div className="diff-pick-body">
        <div className="field">
          <label htmlFor={selectId}>Sentetik örnek</label>
          <select
            id={selectId}
            className="diff-select"
            value={activeSample}
            disabled={loading || samplesLoading}
            onChange={(event) => onPickSample(event.target.value)}
          >
            <option value="">— Örnek seçilmedi —</option>
            {samples.map((sample, index) => (
              <option key={sample.name} value={sample.name}>
                {String(index + 1).padStart(2, '0')} · {sample.title}
              </option>
            ))}
          </select>
        </div>

        <div className="diff-or" aria-hidden="true">
          <span>veya kendi dosyanız</span>
        </div>

        <div className="field">
          <span className="diff-file-label">Yerel manifest dosyası</span>
          <div className="diff-file-row">
            <label
              htmlFor={fileInputId}
              className={`btn btn-ghost btn-small diff-file-pick${loading ? ' is-disabled' : ''}`}
            >
              <UploadIcon size={15} />
              Dosya Seç
            </label>
            <input
              id={fileInputId}
              className="sr-only"
              type="file"
              accept=".txt,.toml,.json,.lock,text/plain,application/json"
              disabled={loading}
              onChange={handleFileChange}
            />
            <span className="diff-file-name">
              {state.file ? `${state.file.name} · ${formatBytes(state.file.size)}` : 'Dosya seçilmedi'}
            </span>
          </div>
          <p className="field-hint">
            <code>requirements.txt</code>, <code>pyproject.toml</code>, <code>package.json</code>,{' '}
            <code>package-lock.json</code>
          </p>
        </div>
      </div>

      <p className="diff-chosen">
        <CheckCircleIcon size={15} />
        <span>
          Seçili kaynak: <strong>{chosen}</strong>
        </span>
      </p>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Sonuçlar                                                                    */
/* -------------------------------------------------------------------------- */

function deltaTone(delta: number): 'is-worse' | 'is-better' | 'is-same' {
  if (delta > 0) {
    return 'is-worse';
  }
  if (delta < 0) {
    return 'is-better';
  }
  return 'is-same';
}

function deltaWord(delta: number): string {
  if (delta > 0) {
    return 'risk arttı';
  }
  if (delta < 0) {
    return 'risk azaldı';
  }
  return 'risk değişmedi';
}

function signedDelta(delta: number): string {
  return delta > 0 ? `+${delta}` : `${delta}`;
}

function DiffResults({ diff }: { diff: ReportDiff }) {
  const tone = deltaTone(diff.score_delta);
  return (
    <div className="results diff-results" aria-live="polite">
      <section className={`diff-summary-card ${tone}`} aria-labelledby="diff-summary-title">
        <div className="diff-summary-head">
          <div>
            <p className="eyebrow">Karşılaştırma özeti</p>
            <h2 id="diff-summary-title">
              {diff.old_filename} <ArrowIcon size={20} /> {diff.new_filename}
            </h2>
          </div>
          <span className={`diff-delta-badge ${tone}`}>
            <span className="diff-delta-label">Risk skoru farkı</span>
            <span className="diff-delta-value">{signedDelta(diff.score_delta)} puan</span>
            <span className="diff-delta-word">{deltaWord(diff.score_delta)}</span>
          </span>
        </div>

        <div className="diff-score-row">
          <div className="diff-score-box">
            <span className="diff-score-caption">Eski · {diff.old_filename}</span>
            <div className="diff-score-line">
              <strong>{diff.old_risk_score}</strong>
              <span>/ 100</span>
            </div>
            <div className="diff-score-chips">
              <span className={`risk-badge risk-${diff.old_risk_level}`}>{diff.old_risk_label}</span>
              <span className="tag">{diff.old_decision_label}</span>
            </div>
          </div>

          <span className="diff-score-arrow" aria-hidden="true">
            <ArrowIcon size={22} />
          </span>

          <div className="diff-score-box is-new">
            <span className="diff-score-caption">Yeni · {diff.new_filename}</span>
            <div className="diff-score-line">
              <strong>{diff.new_risk_score}</strong>
              <span>/ 100</span>
            </div>
            <div className="diff-score-chips">
              <span className={`risk-badge risk-${diff.new_risk_level}`}>{diff.new_risk_label}</span>
              <span className="tag">{diff.new_decision_label}</span>
            </div>
          </div>

          <div className="diff-facts">
            <p className="diff-decision">
              <ShieldIcon size={16} />
              <span>
                <strong>Karar:</strong>{' '}
                {diff.decision_changed
                  ? `${diff.old_decision_label} → ${diff.new_decision_label} (değişti)`
                  : `${diff.new_decision_label} (değişmedi)`}
              </span>
            </p>
            <ul className="diff-stat-list">
              <li>
                <span className="diff-stat-dot dot-added" aria-hidden="true" />
                <strong>{diff.added.length}</strong> paket eklendi
              </li>
              <li>
                <span className="diff-stat-dot dot-removed" aria-hidden="true" />
                <strong>{diff.removed.length}</strong> paket kaldırıldı
              </li>
              <li>
                <span className="diff-stat-dot dot-changed" aria-hidden="true" />
                <strong>{diff.changed.length}</strong> paketin sürümü değişti
              </li>
              <li>
                <span className="diff-stat-dot dot-finding" aria-hidden="true" />
                <strong>{diff.new_findings.length}</strong> yeni bulgu
              </li>
              <li>
                <span className="diff-stat-dot dot-same" aria-hidden="true" />
                <strong>{diff.unchanged_count}</strong> paket değişmedi
              </li>
            </ul>
          </div>
        </div>

        <p className="diff-summary-text">{diff.summary}</p>
      </section>

      <div className="diff-panels">
        <PackagePanel
          title="Eklenen paketler"
          tone="tone-added"
          mode="added"
          items={diff.added}
          emptyText="Eklenen paket yok."
        />
        <PackagePanel
          title="Kaldırılan paketler"
          tone="tone-removed"
          mode="removed"
          items={diff.removed}
          emptyText="Kaldırılan paket yok."
        />
        <PackagePanel
          title="Sürümü değişen paketler"
          tone="tone-changed"
          mode="changed"
          items={diff.changed}
          emptyText="Sürümü değişen paket yok."
        />
      </div>

      <section className="panel" id="diff-yeni-bulgular" aria-labelledby="diff-findings-title">
        <div className="panel-head">
          <div>
            <p className="eyebrow">Yeni risk yüzeyi</p>
            <h2 id="diff-findings-title">
              Yeni ortaya çıkan bulgular <span className="count-badge">{diff.new_findings.length}</span>
            </h2>
          </div>
          <p className="panel-note">Yalnızca yeni manifestte ortaya çıkan bulgular gösterilir</p>
        </div>

        {diff.new_findings.length === 0 ? (
          <div className="empty-success">
            <span className="empty-success-icon" aria-hidden="true">
              <CheckCircleIcon size={26} />
            </span>
            <div>
              <h3>Yeni ortaya çıkan bulgu yok</h3>
              <p>Yeni manifestte, eski manifestte bulunmayan bir risk bulgusu tespit edilmedi.</p>
            </div>
          </div>
        ) : (
          <div className="finding-list">
            {diff.new_findings.map((finding) => (
              <FindingCard key={`${finding.id}-${finding.code}-${finding.package ?? ''}`} finding={finding} />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

interface PackagePanelProps {
  title: string;
  tone: string;
  mode: ListMode;
  items: DiffPackage[];
  emptyText: string;
}

function PackagePanel({ title, tone, mode, items, emptyText }: PackagePanelProps) {
  const sign = mode === 'added' ? '+' : mode === 'removed' ? '−' : '~';
  return (
    <section className={`panel diff-list-panel ${tone}`} aria-label={title}>
      <div className="diff-list-head">
        <h3>
          {title} <span className="count-badge">{items.length}</span>
        </h3>
      </div>
      {items.length === 0 ? (
        <p className="diff-empty">{emptyText}</p>
      ) : (
        <ul className="diff-list">
          {items.map((pkg) => (
            <li key={`${mode}-${pkg.name}-${pkg.version}`} className={`diff-item diff-item-${mode}`}>
              <div className="diff-item-main">
                <span className="diff-item-sign" aria-hidden="true">
                  {sign}
                </span>
                <div className="diff-item-text">
                  <span className="diff-item-name">{pkg.name}</span>
                  <span className="diff-item-versions">
                    {mode === 'changed' ? (
                      <>
                        <code>{pkg.old_version ?? '—'}</code>
                        <ArrowIcon size={13} />
                        <code>{pkg.version}</code>
                      </>
                    ) : (
                      <code>{pkg.version}</code>
                    )}
                  </span>
                </div>
                <span className={`risk-badge risk-${pkg.risk}`}>{pkg.risk_label}</span>
              </div>
              {pkg.risk_codes.length > 0 && (
                <span className="risk-codes diff-item-codes">
                  {pkg.risk_codes.map((code) => (
                    <code key={code}>{code}</code>
                  ))}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function DiffHowTo() {
  return (
    <section className="how" aria-labelledby="diff-how-title">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Nasıl çalışır?</p>
          <h2 id="diff-how-title">Üç adımda manifest karşılaştırması</h2>
        </div>
        <p className="section-note">
          Her iki manifest de aynı çevrimdışı kurallarla taranır; ardından yalnızca farklar listelenir.
        </p>
      </div>
      <div className="how-grid">
        <div className="how-step">
          <span className="how-icon">
            <FileIcon size={22} />
          </span>
          <span className="how-number">01</span>
          <h3>Eski manifesti seçin</h3>
          <p>Referans manifestinizi sentetik örneklerden seçin ya da kendi dosyanızı yükleyin.</p>
        </div>
        <div className="how-step">
          <span className="how-icon">
            <UploadIcon size={22} />
          </span>
          <span className="how-number">02</span>
          <h3>Yeni manifesti seçin</h3>
          <p>Değişikliklerin uygulandığı manifesti ekleyin. Her iki taraf da en fazla 10 MB olabilir.</p>
        </div>
        <div className="how-step">
          <span className="how-icon">
            <LayersIcon size={22} />
          </span>
          <span className="how-number">03</span>
          <h3>Farkı inceleyin</h3>
          <p>
            Eklenen, kaldırılan ve sürümü değişen paketleri; risk skoru farkını ve yeni bulguları Türkçe
            olarak görün.
          </p>
        </div>
      </div>
    </section>
  );
}
