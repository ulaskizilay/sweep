# ADR-0005: Paket kaynağı tag tarball'ıdır, release arşivi değil

- **Durum:** Kabul edildi
- **Tarih:** 2026-11-28
- **İlgili:** ADR-0006, `packaging/README.md`, `.github/workflows/release.yml`

## Bağlam

`sweep-cli` paketi bir sürüm numarası taşımalı ve o numara tek bir commit'i
göstermelidir. İki kaynak mümkündü: GitHub'ın tag için ürettiği kaynak tarball'ı
ve release işinin yüklediği derlenmiş arşiv
(`sweep-<sürüm>-x86_64-linux.tar.gz`).

## Değerlendirilen Seçenekler

1. **Release arşivini paketlemek** — checksum bir kez yüklenir ve kaymaz. Ama
   arşiv önceden derlenmiş x86_64 ikilisi taşır; bu bir `-bin` paketidir ve
   aarch64 için hiçbir şey bırakmaz.
2. **Tag'den `git clone`** — doğru commit, ama `git` ve ağ gerektirir; `makepkg`
   içinde kaynak doğrulaması zorlaşır.
3. **Tag'in GitHub kaynak tarball'ı** — kaynak ağacı, her mimaride derlenir;
   checksum gerçek bir sha256'dır (`SKIP` değil).

## Karar

Üçüncü seçenek. `source=("$pkgname-$pkgver.tar.gz::$url/archive/refs/tags/V$pkgver.tar.gz")`
ve gerçek `sha256sums`. Sürüm ile etiket uyuşmazsa release işi yayın yapmaz:
`V0.1.0` etiketi derlenen ikilinin sürümüyle uyuşmadığı için değil, kendi test
kapısında durduğu için yayınlanmadı; kural yine de aynıdır.

GitHub arşiv dosyalarını geçmişte yeniden üretti. Böyle bir durumda yeni hash
yerel bir bozulma değil, bilinçli bir değişikliktir: `updpkgsums`, ayrı bir
commit, taze `makepkg`.

## Sonuçlar

- **Olumlu:** Paket her mimaride kaynaktan derlenir; sürüm numarası tek bir
  commit'e karşılık gelir; checksum doğrulanabilir.
- **Olumsuz / ödünleşimler:** Hash, GitHub'ın arşiv üretimine bağlıdır ve
  beklenmedik bir anda değişebilir; bu, release arşivine göre daha fazla bakım
  ister.
- **Riskler ve takip:** `pkgver` ile etiket ayrı ayrı güncellenir; ikisinin
  uyuştuğunu `packaging/sweep-cli/PKGBUILD` ve release işi kontrol eder.
