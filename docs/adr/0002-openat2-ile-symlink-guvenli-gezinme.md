# ADR-0002: Dizin tutamaçları `openat2` ile symlink takip etmeden açılır

- **Durum:** Kabul edildi
- **Tarih:** 2026-11-28
- **İlgili:** ADR-0001, `docs/SAFETY.md` (bölüm 5 ve 7)

## Bağlam

Silme, planlanan yolun ebeveyn dizinini tutan bir dosya tanıtıcısı (`dirfd`)
üzerinden yapılır. Ebeveyni açarken bir symlink izlenirse, planlama ile silme
arasında `~/.cache` yerine `~/Documents`a işaret eden bir bağlantı, doğrulanmış
bir yolu doğrulanmamış bir hedefe çevirebilir. Yolun kendisini `canonicalize`
etmek yetmez: kontrol ile `unlinkat` arasındaki yarış açık kalır.

## Değerlendirilen Seçenekler

1. **`canonicalize` + `unlink`** — kolay, taşınabilir. İki ayrı çözümleme
   olduğu için TOCTOU yarışına açıktır; kanonik yol da silme anında aynı yeri
   göstermeyebilir.
2. **Her bileşeni `O_NOFOLLOW` ile `openat` eden elle yürüyüş** — doğru, ama
   hata yapmaya açık ve her yol için bileşen sayısı kadar syscall demek.
3. **`openat2(2)` + `RESOLVE_NO_SYMLINKS`** — çekirdek yolu tek çağrıda,
   atomik olarak çözer; herhangi bir bileşende symlink varsa `ELOOP` döner.

## Karar

Üçüncü seçenek, tek başına yeterli olmadığı için ikinciyle birlikte:
`open_dir_nofollow` önce `openat2` dener; çekirdek desteklemiyorsa (`ENOSYS` /
`EINVAL`) aynı sözleşmeyi sağlayan bileşen yürüyüşüne düşer. `ELOOP` ve `EXDEV`
symlink reddi olarak raporlanır, "dosya yok"a çevrilmez.

İki yolun aynı kararı verdiği varsayım değil, testtir:
`kernels_agree_on_every_component_shape` her iki uygulamayı aynı yol
biçimlerine karşı çalıştırır. `openat2_supported` hangi yolun kullanıldığını
raporlar.

## Sonuçlar

- **Olumlu:** Symlink takibi çekirdek düzeyinde reddedilir; ebeveyn tanıtıcısı
  pinlendiği için sonradan yapılan `rename` silmeyi başka yere yönlendiremez.
- **Olumsuz / ödünleşimler:** İki uygulama bakımı gerekir; yeni bir yol biçimi
  eklenirse diferansiyel test onu yakalar. `openat2` 5.6 öncesi çekirdeklerde
  yoktur, bu yüzden yürüyüş yolu kalıcıdır, geçici bir hile değil.
- **Riskler ve takip:** `openat2` desteklenmeyen bir dosya sisteminde `EINVAL`
  fallback'i tetikler; bu durumda güvenlik özelliği kaybolmaz, yalnızca daha
  yavaş bir yol kullanılır.
