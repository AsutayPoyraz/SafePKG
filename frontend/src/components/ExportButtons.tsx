import { useState } from 'react';
import { exportReport } from '../api';
import { downloadTextFile } from '../download';
import type { ExportFormat, ScanReport } from '../types';
import { AlertIcon, FileIcon, LayersIcon } from './Icons';

interface ExportButtonsProps {
  report: ScanReport;
}

/**
 * Rapor ekranındaki dışa aktarım butonları.
 * - CycloneDX JSON: CycloneDX 1.5 SBOM (sunucuda üretilir).
 * - CSV: formül enjeksiyonuna karşı etkisizleştirilmiş hücrelerle üretilir.
 * Her iki dosya da yalnızca bellekte hazırlanır ve tarayıcının indirme
 * mekanizmasıyla kullanıcıya sunulur.
 */
export function ExportButtons({ report }: ExportButtonsProps) {
  const [busy, setBusy] = useState<ExportFormat | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleExport(format: ExportFormat) {
    if (busy) {
      return;
    }
    setBusy(format);
    setError(null);
    try {
      const file = await exportReport(report, format);
      downloadTextFile(file.filename, file.content, file.media_type);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Dosya hazırlanamadı. Lütfen tekrar deneyin.');
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="export-bar">
      <div className="export-buttons">
        <button
          type="button"
          className="btn btn-ghost btn-small"
          onClick={() => void handleExport('cyclonedx')}
          disabled={busy !== null}
        >
          <LayersIcon size={15} />
          {busy === 'cyclonedx' ? 'Hazırlanıyor…' : 'CycloneDX JSON İndir'}
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-small"
          onClick={() => void handleExport('csv')}
          disabled={busy !== null}
        >
          <FileIcon size={15} />
          {busy === 'csv' ? 'Hazırlanıyor…' : 'CSV İndir'}
        </button>
      </div>
      <span className="export-note">
        CycloneDX 1.5 SBOM ve formül enjeksiyonuna karşı korumalı CSV; içerik yalnızca bellekte üretilir.
      </span>
      {error && (
        <p className="inline-error export-error" role="alert">
          <AlertIcon size={16} />
          {error}
        </p>
      )}
    </div>
  );
}
