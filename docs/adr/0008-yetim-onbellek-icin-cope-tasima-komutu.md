# ADR-0008: Yetim uygulama önbellekleri ayrı `orphans` komutuyla Trash'e taşınır

- **Durum:** Kabul edildi
- **Tarih:** 2026-12-06
- **İlgili:** ADR-0001, `docs/ORPHAN_DATA.md`, `crates/sweep-cli/src/orphan_cache.rs`

## Bağlam

`docs/ORPHAN_DATA.md` içinde yetim uygulama önbelleklerinin (`~/.cache/<app>`)
`sweep clean` kapsamında kalıcı olarak silinmesi reddedilmişti. Gerekçe,
`ms-playwright` ve `transcribe-venv` gibi masaüstü dosyası, `PATH` komutu veya
pacman paketi olmayan kütüphane/ortam önbelleklerinin yanlış pozitif üretmesi ve
kalıcı `unlinkat` işleminin geri döndürülemez veri kaybına yol açmasıydı.

Buna karşın kullanıcıların `sweep status` içinde gördüğü çok gigabaytlık yetim
önbellek adaylarını güvenli, geri alınabilir ve kontrollü biçimde
temizleyebilmesi için ayrı bir iş akışına ihtiyaç vardır.

## Değerlendirilen Seçenekler

1. **`sweep clean` içine `if-missing-owner` kuralı eklemek** — Otomatik silme
   planına dahil eder; yanlış pozitifte kalıcı veri kaybı riski taşır ve
   `docs/ORPHAN_DATA.md` kararını bozar.
2. **Ayrı `sweep orphans` komutu ve yalnızca Trash'e taşıma** — Varsayılan
   olarak salt okunur listeleme yapar; `--trash` verildiğinde yaş eşiği
   (`--min-age`, varsayılan 30 gün) ve onay kapısından sonra freedesktop
   Trash'e (`renameat2`) taşır.
3. **Yalnızca `sweep status` içinde bırakmak** — Kullanıcıya doğrudan aksiyon
   yolu sunmaz.

## Karar

İkinci seçenek. `sweep orphans` ayrı bir alt komut olarak eklenir:

- Varsayılan çalışmada yalnızca adayları boyut ve son değişiklik yaşıyla
  listeler; dosya sistemini değiştirmez.
- `--trash` yalnızca `--min-age` (varsayılan 30 gün) eşiğini geçen veya
  kullanıcının isimle seçtiği adayları hedef alır ve kalıcı silme yerine
  `Trash::send` ile geri alınabilir biçimde çöp kutusuna taşır.
- Onay kapısı (`consent::ask` veya `--yes`) zorunludur ve her taşıma
  `operations.jsonl` içine `cmd = "orphans"` olarak yazılır.
- `orphan_cache` tarayıcısı katalog kuralları, `user.cache.residual` dışlama
  listesi, paylaşılan oturum önbellekleri, `PATH` komutları, `.desktop`
  girdileri yanında yerel/sistem Flatpak uygulama dizinlerini de kontrol eder.

## Sonuçlar

- **Olumlu:** `sweep clean` güvenlik sınırı ve `unlinkat` hunisi değişmez;
  yanlış pozitif durumunda kullanıcı dosyalarını çöp kutusundan geri alabilir.
- **Olumsuz / ödünleşimler:** Çöp kutusu dolana kadar disk alanı hemen boşalmaz;
  kullanıcı istediğinde çöpü ayrıca boşaltmalıdır.
- **Riskler ve takip:** Yeni paylaşılan önbellek isimleri çıktıkça
  `orphan_cache::SHARED_NAMES` listesi güncel tutulmalıdır.
