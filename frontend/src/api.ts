import type { ExportFile, ExportFormat, ReportDiff, SampleInfo, ScanReport } from './types';

/**
 * Tüm istekler göreli /api yolu üzerinden yerel FastAPI sunucusuna gider.
 * Vite geliştirme ve önizleme sunucusu bu yolu 127.0.0.1:8000 adresine
 * yönlendirir; tarayıcı hiçbir harici alan adına bağlanmaz.
 */
const API_BASE = '/api';

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function readError(response: Response): Promise<string> {
  try {
    const payload: unknown = await response.json();
    if (payload && typeof payload === 'object' && 'detail' in payload) {
      const detail = (payload as { detail?: unknown }).detail;
      if (typeof detail === 'string' && detail.trim()) {
        return detail;
      }
    }
  } catch {
    // Gövde JSON değilse aşağıdaki genel mesaja düşülür.
  }
  if (response.status === 413) {
    return 'Yükleme 10 MB sınırını aşıyor.';
  }
  return `Sunucu isteği reddetti (HTTP ${response.status}).`;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: { Accept: 'application/json', ...(init?.headers ?? {}) },
    });
  } catch {
    throw new ApiError(
      'SafePKG API sunucusuna ulaşılamadı. Backend’in 127.0.0.1:8000 adresinde çalıştığından emin olun.',
      0,
    );
  }
  if (!response.ok) {
    throw new ApiError(await readError(response), response.status);
  }
  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError('Sunucudan geçersiz bir yanıt alındı.', response.status);
  }
}

export function fetchSamples(): Promise<SampleInfo[]> {
  return request<SampleInfo[]>('/samples');
}

export function scanSample(sampleName: string): Promise<ScanReport> {
  return request<ScanReport>(`/samples/${encodeURIComponent(sampleName)}`, { method: 'POST' });
}

export function scanFile(file: File): Promise<ScanReport> {
  const form = new FormData();
  form.append('file', file, file.name);
  return request<ScanReport>('/scan', { method: 'POST', body: form });
}

export function scanText(filename: string, content: string): Promise<ScanReport> {
  return request<ScanReport>('/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ filename, content }),
  });
}

/** Karşılaştırmada bir tarafın kaynağı: whitelist'teki sentetik örnek ya da yerel dosya. */
export type DiffSource =
  | { kind: 'sample'; name: string }
  | { kind: 'file'; file: File };

function appendDiffSide(form: FormData, side: 'old' | 'new', source: DiffSource): void {
  if (source.kind === 'sample') {
    form.append(`${side}_sample`, source.name);
  } else {
    form.append(`${side}_file`, source.file, source.file.name);
  }
}

/** İki manifesti sunucuda taratıp karşılaştırır (multipart: old_ ve new_ alanları). */
export function diffManifests(oldSource: DiffSource, newSource: DiffSource): Promise<ReportDiff> {
  const form = new FormData();
  appendDiffSide(form, 'old', oldSource);
  appendDiffSide(form, 'new', newSource);
  return request<ReportDiff>('/diff', { method: 'POST', body: form });
}

/**
 * Daha önce alınmış bir tarama raporundan indirilebilir dosya içeriği ister.
 * CSV formül enjeksiyonu koruması ve CycloneDX SBOM üretimi sunucuda yapılır;
 * içerik yalnızca bellekte hazırlanır, diske yazılmaz.
 */
export function exportReport(report: ScanReport, format: ExportFormat): Promise<ExportFile> {
  return request<ExportFile>(`/export/${format}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ report }),
  });
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toLocaleString('tr-TR', { maximumFractionDigits: 1 })} KB`;
  }
  return `${(bytes / (1024 * 1024)).toLocaleString('tr-TR', { maximumFractionDigits: 1 })} MB`;
}
