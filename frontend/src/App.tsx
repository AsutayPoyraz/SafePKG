import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchSamples, scanFile, scanSample, scanText } from './api';
import { DiffView } from './components/DiffView';
import { Results } from './components/Results';
import { ScannerPanel } from './components/ScannerPanel';
import {
  AlertIcon,
  CheckCircleIcon,
  LayersIcon,
  LockIcon,
  OfflineIcon,
  SearchIcon,
  ShieldIcon,
  UploadIcon,
} from './components/Icons';
import type { SampleInfo, ScanReport } from './types';

type ViewMode = 'scan' | 'diff';

export default function App() {
  const [samples, setSamples] = useState<SampleInfo[]>([]);
  const [samplesLoading, setSamplesLoading] = useState(true);
  const [samplesError, setSamplesError] = useState<string | null>(null);

  const [view, setView] = useState<ViewMode>('scan');
  const [report, setReport] = useState<ScanReport | null>(null);
  const [reportKey, setReportKey] = useState(0);
  const [scanning, setScanning] = useState(false);
  const [activeTask, setActiveTask] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const resultsRef = useRef<HTMLDivElement>(null);

  const loadSamples = useCallback(async () => {
    setSamplesLoading(true);
    setSamplesError(null);
    try {
      const data = await fetchSamples();
      setSamples(data);
    } catch (caught) {
      setSamplesError(caught instanceof Error ? caught.message : 'Örnekler yüklenemedi.');
    } finally {
      setSamplesLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSamples();
  }, [loadSamples]);

  useEffect(() => {
    if (!report || !resultsRef.current) {
      return;
    }
    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    resultsRef.current.scrollIntoView({
      behavior: reduceMotion ? 'auto' : 'smooth',
      block: 'start',
    });
  }, [report, reportKey]);

  async function runScan(task: string, action: () => Promise<ScanReport>) {
    if (scanning) {
      return;
    }
    setScanning(true);
    setActiveTask(task);
    setError(null);
    try {
      const result = await action();
      setReport(result);
      setReportKey((value) => value + 1);
    } catch (caught) {
      setError(
        caught instanceof Error
          ? caught.message
          : 'Tarama sırasında beklenmeyen bir hata oluştu. Lütfen tekrar deneyin.',
      );
    } finally {
      setScanning(false);
      setActiveTask(null);
    }
  }

  function handleScanFile(file: File) {
    void runScan(`"${file.name}" analiz ediliyor…`, () => scanFile(file));
  }

  function handleScanText(filename: string, content: string) {
    void runScan(`"${filename}" analiz ediliyor…`, () => scanText(filename, content));
  }

  function handleScanSample(sampleName: string) {
    const info = samples.find((sample) => sample.name === sampleName);
    const label = info ? `"${info.title}" taranıyor…` : 'Sentetik örnek taranıyor…';
    void runScan(label, () => scanSample(sampleName));
  }

  return (
    <div className="app">
      <header className="hero">
        <div className="hero-inner">
          <div className="hero-top">
            <a className="brand" href="#top" id="top" aria-label="SafePKG ana sayfa">
              <span className="brand-mark" aria-hidden="true">
                <ShieldIcon size={25} />
              </span>
              <span className="brand-text">
                <span className="brand-name">SafePKG</span>
                <span className="brand-sub">paket güvenlik tarayıcısı</span>
              </span>
            </a>
            <ul className="hero-pills" aria-label="Temel ilkeler">
              <li>
                <OfflineIcon size={15} /> Çevrimdışı
              </li>
              <li>
                <LayersIcon size={15} /> Durumsuz
              </li>
              <li>
                <LockIcon size={15} /> Script çalıştırmaz
              </li>
            </ul>
          </div>

          <div className="hero-copy">
            <p className="hero-kicker">Supply-chain güvenlik tarayıcısı</p>
            <h1>
              Paketlerinizi kurmadan önce <span className="hero-accent">tanıyın.</span>
            </h1>
            <p className="hero-lead">
              Typosquatting, şüpheli kurulum script’leri, sabitlenmemiş sürümler, doğrudan
              URL/Git bağımlılıkları ve indeks ya da bütünlük sorunlarını tek bir manifestten
              tespit edin. Manifestleri karşılaştırın, özel kural setinizle engelleyin ve CycloneDX
              SBOM dışa aktarın. Hiçbir paket kurulmaz, hiçbir script çalıştırılmaz, hiçbir veri dışarı
              gönderilmez.
            </p>
          </div>
        </div>
      </header>

      <main className="container">
        <nav className="view-tabs" aria-label="Görünüm seçimi">
          <button
            type="button"
            className={`view-tab${view === 'scan' ? ' is-active' : ''}`}
            aria-pressed={view === 'scan'}
            onClick={() => setView('scan')}
          >
            <ShieldIcon size={17} />
            Tara
          </button>
          <button
            type="button"
            className={`view-tab${view === 'diff' ? ' is-active' : ''}`}
            aria-pressed={view === 'diff'}
            onClick={() => setView('diff')}
          >
            <LayersIcon size={17} />
            Karşılaştır (Diff)
            <span className="view-tab-badge">Tek tıkla demo</span>
          </button>
        </nav>

        {view === 'scan' ? (
          <>
            {error && (
              <div className="error-banner" role="alert">
                <AlertIcon size={20} />
                <div>
                  <strong>Tarama tamamlanamadı.</strong>
                  <p>{error}</p>
                </div>
                <button
                  type="button"
                  className="banner-close"
                  aria-label="Hata mesajını kapat"
                  onClick={() => setError(null)}
                >
                  Kapat
                </button>
              </div>
            )}

            <ScannerPanel
              samples={samples}
              samplesLoading={samplesLoading}
              samplesError={samplesError}
              onReloadSamples={() => void loadSamples()}
              onScanFile={handleScanFile}
              onScanText={handleScanText}
              onScanSample={handleScanSample}
              loading={scanning}
              activeTask={activeTask}
            />

            <div ref={resultsRef} className="results-anchor">
              {report ? (
                <Results key={reportKey} report={report} />
              ) : (
                <section className="how" aria-labelledby="how-title">
                  <div className="section-heading">
                    <div>
                      <p className="eyebrow">Nasıl çalışır?</p>
                      <h2 id="how-title">Üç adımda, tamamen çevrimdışı</h2>
                    </div>
                    <p className="section-note">
                      Tüm analiz Python standart kütüphanesiyle bellekte yapılır; dış ağ çağrısı, veritabanı
                      veya canlı kayıt defteri sorgusu yoktur.
                    </p>
                  </div>
                  <div className="how-grid">
                    <div className="how-step">
                      <span className="how-icon">
                        <UploadIcon size={22} />
                      </span>
                      <span className="how-number">01</span>
                      <h3>Manifesti verin</h3>
                      <p>
                        Dosyayı sürükleyip bırakın, yapıştırın ya da hazır sentetik örneklerden birini seçin.
                        Girdi en fazla 10 MB olabilir.
                      </p>
                    </div>
                    <div className="how-step">
                      <span className="how-icon">
                        <SearchIcon size={22} />
                      </span>
                      <span className="how-number">02</span>
                      <h3>Statik kurallar çalışsın</h3>
                      <p>
                        Popüler paket listesine karşı düzenleme mesafesi, kurulum kancası belirtileri, sürüm
                        aralıkları, kaynak URL’leri ve bütünlük hash’leri denetlenir.
                      </p>
                    </div>
                    <div className="how-step">
                      <span className="how-icon">
                        <CheckCircleIcon size={22} />
                      </span>
                      <span className="how-number">03</span>
                      <h3>Risk kararını alın</h3>
                      <p>
                        0–100 arası skor, şiddet dağılımı, bulgu kanıtları, bağımlılık tablosu ve şüpheli
                        script önizlemesiyle net bir karar görün.
                      </p>
                    </div>
                  </div>
                </section>
              )}
            </div>
          </>
        ) : (
          <DiffView
            samples={samples}
            samplesLoading={samplesLoading}
            samplesError={samplesError}
            onReloadSamples={() => void loadSamples()}
          />
        )}
      </main>

      <footer className="footer">
        <div className="footer-inner">
          <span>
            <strong>SafePKG</strong> v1.0.0 · Çevrimdışı, durumsuz ve bağımsız paket güvenlik tarayıcısı
          </span>
          <span>MIT Lisansı · © 2026 Asutay Poyraz</span>
        </div>
      </footer>
    </div>
  );
}
