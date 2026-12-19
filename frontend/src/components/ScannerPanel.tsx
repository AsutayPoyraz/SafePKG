import { useMemo, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { formatBytes } from '../api';
import { MAX_UPLOAD_BYTES, type SampleInfo } from '../types';
import {
  AlertIcon,
  ArrowIcon,
  ClipboardIcon,
  FileIcon,
  FlaskIcon,
  LayersIcon,
  RefreshIcon,
  UploadIcon,
} from './Icons';

type InputMode = 'file' | 'text';

interface ScannerPanelProps {
  samples: SampleInfo[];
  samplesLoading: boolean;
  samplesError: string | null;
  onReloadSamples: () => void;
  onScanFile: (file: File) => void;
  onScanText: (filename: string, content: string) => void;
  onScanSample: (sampleName: string) => void;
  loading: boolean;
  activeTask: string | null;
}

const ECOSYSTEM_LABELS: Record<string, string> = {
  pypi: 'PyPI',
  npm: 'npm',
};

function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function ScannerPanel({
  samples,
  samplesLoading,
  samplesError,
  onReloadSamples,
  onScanFile,
  onScanText,
  onScanSample,
  loading,
  activeTask,
}: ScannerPanelProps) {
  const [mode, setMode] = useState<InputMode>('file');
  const [isDragging, setIsDragging] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [filename, setFilename] = useState('requirements.txt');
  const [content, setContent] = useState('');
  const fileInputRef = useRef<HTMLInputElement>(null);

  const textBytes = useMemo(() => byteLength(content), [content]);
  const textTooLarge = textBytes > MAX_UPLOAD_BYTES;

  function switchMode(next: InputMode) {
    if (loading || next === mode) {
      return;
    }
    setMode(next);
    setLocalError(null);
  }

  function handleFile(file: File | undefined | null) {
    if (!file) {
      return;
    }
    setLocalError(null);
    if (file.size > MAX_UPLOAD_BYTES) {
      setLocalError(
        `"${file.name}" dosyası ${formatBytes(file.size)} boyutunda. Yükleme sınırı 10 MB'tır.`,
      );
      return;
    }
    if (file.size === 0) {
      setLocalError(`"${file.name}" dosyası boş. Lütfen geçerli bir manifest seçin.`);
      return;
    }
    onScanFile(file);
  }

  function handleDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    setIsDragging(false);
    if (loading) {
      return;
    }
    handleFile(event.dataTransfer.files?.[0]);
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (loading) {
      return;
    }
    setLocalError(null);
    const cleanName = filename.trim();
    if (!cleanName) {
      setLocalError('Lütfen bir dosya adı girin (ör. requirements.txt veya package.json).');
      return;
    }
    if (!content.trim()) {
      setLocalError('Manifest içeriği boş olamaz. Lütfen bağımlılık tanımlarını yapıştırın.');
      return;
    }
    if (textTooLarge) {
      setLocalError(
        `Yapıştırılan içerik ${formatBytes(textBytes)} boyutunda. Yükleme sınırı 10 MB'tır.`,
      );
      return;
    }
    onScanText(cleanName, content);
  }

  return (
    <section className="scanner" aria-labelledby="scanner-title">
      <div className="scanner-card">
        <div className="scanner-head">
          <div>
            <p className="eyebrow">Manifest taraması</p>
            <h2 id="scanner-title">Bağımlılıklarınızı saniyeler içinde denetleyin</h2>
            <p className="scanner-lead">
              <code>requirements.txt</code>, <code>pyproject.toml</code>, <code>package.json</code>{' '}
              veya <code>package-lock.json</code> yükleyin. Dosyalar yalnızca bellekte işlenir.
            </p>
          </div>
          <div className="limit-pill" title="Yükleme başına üst sınır">
            <LayersIcon size={16} />
            <span>10 MB sınırı</span>
          </div>
        </div>

        <div className="mode-tabs" role="tablist" aria-label="Girdi yöntemi">
          <button
            type="button"
            role="tab"
            id="tab-file"
            aria-selected={mode === 'file'}
            aria-controls="panel-file"
            className={`mode-tab${mode === 'file' ? ' is-active' : ''}`}
            onClick={() => switchMode('file')}
            disabled={loading}
          >
            <UploadIcon size={18} />
            Dosya Yükle
          </button>
          <button
            type="button"
            role="tab"
            id="tab-text"
            aria-selected={mode === 'text'}
            aria-controls="panel-text"
            className={`mode-tab${mode === 'text' ? ' is-active' : ''}`}
            onClick={() => switchMode('text')}
            disabled={loading}
          >
            <ClipboardIcon size={18} />
            Ham Metin Yapıştır
          </button>
        </div>

        {mode === 'file' ? (
          <div role="tabpanel" id="panel-file" aria-labelledby="tab-file" className="tab-panel">
            <label
              htmlFor="manifest-file"
              className={`dropzone${isDragging ? ' is-dragging' : ''}${loading ? ' is-disabled' : ''}`}
              onDragOver={(event) => {
                event.preventDefault();
                if (!loading) {
                  setIsDragging(true);
                }
              }}
              onDragLeave={(event) => {
                event.preventDefault();
                setIsDragging(false);
              }}
              onDrop={handleDrop}
            >
              <input
                ref={fileInputRef}
                id="manifest-file"
                className="sr-only"
                type="file"
                accept=".txt,.toml,.json,.lock,text/plain,application/json"
                disabled={loading}
                onChange={(event) => {
                  handleFile(event.target.files?.[0]);
                  // Aynı dosyanın yeniden seçilebilmesi için girdiyi sıfırla.
                  event.target.value = '';
                }}
              />
              <span className="dropzone-icon" aria-hidden="true">
                <UploadIcon size={28} />
              </span>
              <span className="dropzone-title">
                {isDragging ? 'Dosyayı buraya bırakın' : 'Manifest dosyasını buraya sürükleyin'}
              </span>
              <span className="dropzone-hint">
                veya <span className="link-like">bilgisayarınızdan seçin</span> · en fazla 10 MB
              </span>
              <span className="dropzone-formats">
                <span>.txt</span>
                <span>.toml</span>
                <span>.json</span>
              </span>
            </label>
            <p className="privacy-note">
              <FileIcon size={15} />
              Dosya diske kaydedilmez, bir sunucuda saklanmaz ve taranan paketlerin hiçbir script’i
              çalıştırılmaz.
            </p>
          </div>
        ) : (
          <div role="tabpanel" id="panel-text" aria-labelledby="tab-text" className="tab-panel">
            <form className="paste-form" onSubmit={handleSubmit}>
              <div className="field">
                <label htmlFor="paste-filename">Dosya adı</label>
                <input
                  id="paste-filename"
                  type="text"
                  value={filename}
                  onChange={(event) => setFilename(event.target.value)}
                  placeholder="requirements.txt"
                  spellCheck={false}
                  autoComplete="off"
                  disabled={loading}
                />
                <p className="field-hint">
                  Tür tespiti dosya adına göre yapılır: <code>requirements.txt</code>,{' '}
                  <code>pyproject.toml</code>, <code>package.json</code>, <code>package-lock.json</code>.
                </p>
              </div>
              <div className="field">
                <div className="field-label-row">
                  <label htmlFor="paste-content">Manifest içeriği</label>
                  <span className={`byte-counter${textTooLarge ? ' is-over' : ''}`}>
                    {formatBytes(textBytes)} / 10 MB
                  </span>
                </div>
                <textarea
                  id="paste-content"
                  value={content}
                  onChange={(event) => setContent(event.target.value)}
                  placeholder={'requests==2.32.3\nflask==3.0.3'}
                  rows={9}
                  spellCheck={false}
                  disabled={loading}
                />
              </div>
              {localError && (
                <p className="inline-error" role="alert">
                  <AlertIcon size={17} />
                  {localError}
                </p>
              )}
              <div className="paste-actions">
                <button type="submit" className="btn btn-primary" disabled={loading || textTooLarge}>
                  <ShieldSearchIcon />
                  Manifesti Tara
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={loading || (!content && !localError)}
                  onClick={() => {
                    setContent('');
                    setLocalError(null);
                  }}
                >
                  Temizle
                </button>
              </div>
            </form>
          </div>
        )}

        {mode === 'file' && localError && (
          <p className="inline-error" role="alert">
            <AlertIcon size={17} />
            {localError}
          </p>
        )}

        {loading && activeTask && (
          <div className="scan-status" role="status" aria-live="polite">
            <span className="spinner" aria-hidden="true" />
            <span>{activeTask}</span>
          </div>
        )}
      </div>

      <div className="samples">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Sentetik örnekler</p>
            <h2>Tek tıkla demo</h2>
          </div>
          <p className="section-note">
            Aşağıdaki üç örnek deterministik olarak üretilmiştir; alan adları <code>.invalid</code>{' '}
            altındadır ve gerçek bir hizmete işaret etmez.
          </p>
        </div>

        {samplesError ? (
          <div className="sample-error" role="alert">
            <AlertIcon size={18} />
            <div>
              <strong>Örnekler yüklenemedi.</strong>
              <p>{samplesError}</p>
            </div>
            <button type="button" className="btn btn-small" onClick={onReloadSamples}>
              <RefreshIcon size={15} />
              Yeniden dene
            </button>
          </div>
        ) : (
          <div className="sample-grid">
            {samplesLoading && samples.length === 0
              ? [0, 1, 2].map((item) => (
                  <div className="sample-card sample-skeleton" key={item} aria-hidden="true">
                    <span className="skeleton-line short" />
                    <span className="skeleton-line" />
                    <span className="skeleton-line" />
                  </div>
                ))
              : samples.map((sample, index) => (
                  <button
                    key={sample.name}
                    type="button"
                    className="sample-card"
                    onClick={() => onScanSample(sample.name)}
                    disabled={loading}
                    aria-label={`${sample.title} örneğini tara`}
                  >
                    <span className="sample-top">
                      <span className="sample-number">
                        {String(index + 1).padStart(2, '0')}
                      </span>
                      <span className="sample-tags">
                        <span className="tag tag-eco">
                          {ECOSYSTEM_LABELS[sample.ecosystem] ?? sample.ecosystem}
                        </span>
                        <span className="tag">{formatBytes(sample.size_bytes)}</span>
                      </span>
                    </span>
                    <span className="sample-title">{sample.title}</span>
                    <span className="sample-desc">{sample.description}</span>
                    <span className="sample-action">
                      <FlaskIcon size={15} />
                      Bu örneği tara
                      <ArrowIcon size={15} />
                    </span>
                  </button>
                ))}
          </div>
        )}
      </div>
    </section>
  );
}

function ShieldSearchIcon() {
  return (
    <svg
      width="18"
      height="18"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.9"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d="M12 3 4.5 6v5.4c0 4.6 3.1 7.7 7.5 9.6 4.4-1.9 7.5-5 7.5-9.6V6L12 3Z" />
      <circle cx="11.3" cy="11.3" r="2.6" />
      <path d="m13.3 13.3 2 2" />
    </svg>
  );
}
