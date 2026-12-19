/**
 * Bellekte üretilmiş bir metin dosyasını tarayıcının indirme mekanizmasıyla
 * kullanıcıya sunar. Harici adres kullanılmaz; blob adresi kısa süre sonra
 * serbest bırakılır.
 */
export function downloadTextFile(filename: string, content: string, mediaType: string): void {
  const blob = new Blob([content], { type: `${mediaType};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1500);
}
