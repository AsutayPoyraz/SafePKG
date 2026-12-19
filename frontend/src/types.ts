export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type RiskLevel = 'clean' | 'low' | 'medium' | 'high' | 'critical';
export type Decision = 'pass' | 'review' | 'block';

export interface Finding {
  id: string;
  code: string;
  title: string;
  severity: Severity;
  category: string;
  message: string;
  file: string;
  line: number | null;
  package: string | null;
  evidence: string | null;
  recommendation: string | null;
}

export interface Dependency {
  name: string;
  version: string;
  source: string;
  source_label: string;
  ecosystem: string;
  section: string;
  line: number | null;
  risk: RiskLevel;
  risk_label: string;
  risk_codes: string[];
}

export interface ScriptPreview {
  hook: string;
  command: string;
  suspicious: boolean;
  indicators: string[];
}

export interface ScoreContribution {
  code: string;
  title: string;
  severity: Severity;
  count: number;
  points: number;
}

export interface ScanReport {
  tool: string;
  version: string;
  filename: string;
  manifest_type: string;
  manifest_label: string;
  ecosystem: string;
  risk_score: number;
  risk_level: RiskLevel;
  risk_label: string;
  decision: Decision;
  decision_label: string;
  summary: string;
  severity_counts: Record<Severity, number>;
  findings: Finding[];
  dependencies: Dependency[];
  scripts: ScriptPreview[];
  score_breakdown: ScoreContribution[];
  parse_errors: string[];
  total_dependencies: number;
  total_findings: number;
}

export interface SampleInfo {
  name: string;
  title: string;
  description: string;
  manifest_type: string;
  ecosystem: string;
  size_bytes: number;
}

export type ExportFormat = 'csv' | 'cyclonedx';

export interface ExportFile {
  format: ExportFormat;
  filename: string;
  media_type: string;
  content: string;
}

export interface DiffPackage {
  name: string;
  version: string;
  old_version: string | null;
  risk: RiskLevel;
  risk_label: string;
  risk_codes: string[];
  source: string;
  source_label: string;
}

export interface ReportDiff {
  tool: string;
  version: string;
  old_filename: string;
  new_filename: string;
  old_manifest_label: string;
  new_manifest_label: string;
  old_ecosystem: string;
  new_ecosystem: string;
  old_risk_score: number;
  new_risk_score: number;
  score_delta: number;
  old_risk_level: RiskLevel;
  new_risk_level: RiskLevel;
  old_risk_label: string;
  new_risk_label: string;
  old_decision: Decision;
  new_decision: Decision;
  old_decision_label: string;
  new_decision_label: string;
  decision_changed: boolean;
  added: DiffPackage[];
  removed: DiffPackage[];
  changed: DiffPackage[];
  new_findings: Finding[];
  unchanged_count: number;
  summary: string;
}

export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Kritik',
  high: 'Yüksek',
  medium: 'Orta',
  low: 'Düşük',
  info: 'Bilgi',
};

export const RISK_LABELS: Record<RiskLevel, string> = {
  clean: 'Temiz',
  low: 'Düşük',
  medium: 'Orta',
  high: 'Yüksek',
  critical: 'Kritik',
};

export const DECISION_LABELS: Record<Decision, string> = {
  pass: 'Geçti',
  review: 'İnceleme gerekli',
  block: 'Engellendi',
};

export const SOURCE_LABELS: Record<string, string> = {
  registry: 'Kayıt defteri',
  locked: 'Kilit dosyası',
  git: 'Git',
  url: 'Doğrudan URL',
  file: 'Yerel dosya',
  unknown: 'Bilinmiyor',
};

export const CATEGORY_LABELS: Record<string, string> = {
  typosquatting: 'Typosquatting',
  install_script: "Kurulum script'i",
  version_pinning: 'Sürüm sabitleme',
  dependency_source: 'Bağımlılık kaynağı',
  registry_integrity: 'İndeks ve bütünlük',
  manifest: 'Manifest',
  custom_rules: 'Özel kurallar',
};

export const INDICATOR_LABELS: Record<string, string> = {
  curl: 'curl',
  wget: 'wget',
  'invoke-webrequest': 'Invoke-WebRequest',
  'sh -c': 'sh -c',
  'cmd /c': 'cmd /c',
  powershell: 'PowerShell',
  base64: 'base64 gizleme',
  eval: 'eval',
  'remote-url': 'Uzak URL',
};

export const HOOK_DESCRIPTIONS: Record<string, string> = {
  preinstall: 'Paket kurulmadan hemen önce çalışır.',
  install: 'Paket kurulumu sırasında çalışır.',
  postinstall: 'Paket kurulduktan hemen sonra çalışır.',
  prepare: 'Paket hazırlanırken (kurulum ve yayın öncesi) çalışır.',
};

export function indicatorLabel(indicator: string): string {
  return INDICATOR_LABELS[indicator] ?? indicator;
}

export function sourceLabel(source: string, fallback?: string): string {
  return SOURCE_LABELS[source] ?? fallback ?? source;
}

export function categoryLabel(category: string): string {
  return CATEGORY_LABELS[category] ?? category;
}
