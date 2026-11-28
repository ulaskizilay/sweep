# ADR-0006: `sweep-cli` ve `sweep-cli-git` ayrı paketlerdir

- **Durum:** Kabul edildi
- **Tarih:** 2026-11-28
- **İlgili:** ADR-0005, `packaging/README.md`

## Bağlam

İki farklı kullanıcı beklentisi var: sürüm numarası anlamlı, tek bir commit'e
sabitlenmiş bir paket isteyenler ve `main`'in son halini denemek isteyenler. Tek
bir paket ikisini birden karşılayamaz: ya sürüm numarası hangi commit'ten
geldiğini söylemez, ya da kullanıcı her seferinde elle güncellemek zorunda kalır.

## Değerlendirilen Seçenekler

1. **Yalnızca `sweep-cli`** — kararlı, ama `main`'i denemek için kaynaktan
   derleme gerekir; hata bildiren kullanıcı hangi commit'te olduğunu söyleyemez.
2. **Yalnızca `sweep-cli-git`** — güncel, ama "0.1.2" gibi anlamlı bir sürüm
   numarası hiç yoktur.
3. **İkisi birden, birbirleriyle çakışacak şekilde** — kararlı paket etiketten,
   takip paketi `main`'den derlenir; ikisi aynı anda kurulamaz.

## Karar

Üçüncü seçenek. `sweep-cli` `V*` etiketinin kaynak tarball'ından, `sweep-cli-git`
ise derleme anındaki `main`'den derlenir. İkisi de `sweep` ve `sweep-cli`
sağlar; `sweep-cli` `sweep-cli-git` ile, `sweep-cli-git` ise `sweep-cli` ve
`sweep` ile çakışır. Aynı anda kurulurlarsa `/usr/bin/sweep` iki sahip kazanır ve
pacman bir sonraki yükseltmede seçim yapmak zorunda kalır.

Sürüm anlamları bilinçli olarak farklıdır: `sweep-cli` sürümü etiketi taşır,
`sweep-cli-git` paket sürümü `r<commit-sayısı>.<kısa-sha>` biçimindedir; ikilinin
`--version` çıktısı ise her yerde crate sürümüdür. Bir hata bildiriminde commit'i
belirten şey paket sürümüdür.

## Sonuçlar

- **Olumlu:** Kullanıcı beklentisine göre paket seçebilir; hata bildiriminde
  commit kimliği kaybolmaz.
- **Olumsuz / ödünleşimler:** İki PKGBUILD ve iki `.SRCINFO` bakımı gerekir.
  `package()` fakeroot altında çalıştığı ve `sweep` root olmayı reddettiği için
  tamamlamalar ve man sayfaları `build()` aşamasında, normal kullanıcı olarak
  üretilir; `crates/sweep-cli/tests/packaging.rs` bunu denetler.
- **Riskler ve takip:** `sweep-cli-git`'in statik `pkgver` değeri
  `r0.g0000000`'dır ve gerçek bir derlemeyle karıştırılamaz; `pkgver()` bunu
  derleme anında değiştirir.
