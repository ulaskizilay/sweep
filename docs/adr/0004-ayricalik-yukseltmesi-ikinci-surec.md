# ADR-0004: Ayrıcalık yükseltmesi ikinci süreç ve sabit argv ile yapılır

- **Durum:** Kabul edildi
- **Tarih:** 2026-11-28
- **İlgili:** ADR-0001, `docs/SAFETY.md` (bölüm 11)

## Bağlam

Katalog ve kullanıcı katmanı `$HOME` üzerinden çözülür; durum dizini de
kullanıcıya aittir. Buna karşılık `/var/cache` ve `/var/log` gibi kökler yalnızca
root ile silinebilir. `sweep`'in tamamını root olarak çalıştırmak, kullanıcı
girdisini ve kullanıcıya ait dosyaları root yetkisiyle işlemek demektir.

## Değerlendirilen Seçenekler

1. **setuid-root binary** — tek süreç, ama tüm ayrıştırma ve katalog kodu root
   yetkisiyle çalışır; saldırı yüzeyi kabul edilemez.
2. **Root olarak başlayıp yetki düşürmek** — `$HOME` ve XDG çözümü rootun
   ortamına bağlı kalır; hangi kullanıcı adına çalıştığını belirlemek ayrı bir
   güvenlik problemi üretir.
3. **Kullanıcı süreci planlar; onaydan sonra aynı binary `run0`/`sudo` ile
   sabit argv ve stdin üzerinden plan alarak ikinci kez çalışır.**

## Karar

Üçüncü seçenek. Çocuk süreç `__apply` sabit komutuyla başlatılır; komut
satırından gelen hiçbir şey argv'ye argüman ekleyemez ve kabuk (`sh -c`) hiç
kullanılmaz. Plan JSON olarak stdin'den geçer; yollar metin değil bayt olduğu
için hex olarak taşınır, `dev`/`ino` yanında gelir.

Çocuk ebeveyne güvenmez: izin listesini derlenmiş katalogdan yeniden türetir,
tanımadığı kural kimliğini ve liste dışındaki yolu reddeder. Kullanıcı katmanını
(`rules.d`) hiç okumaz, böylece bir overlay root silme yetkisini genişletemez.
Root, kullanıcının durum dizinine yazmaz; sonuçları stdout'ta bildirir, işlem
günlüğünü kullanıcı süreci tek yazar olarak ekler.

## Sonuçlar

- **Olumlu:** Ayrıcalıklı kod yolu küçüktür ve yalnızca doğrulanmış öğeleri
  görür; denetim kaydında tek yazar kalır.
- **Olumsuz / ödünleşimler:** Parola sorulurken plan bayatlayabilir; çocuk
  `dev`/`ino` uyuşmazlığını reddeder (`SAFETY.md`, R12). Root'a ait bir önbellek,
  yükseltme olmadan planlanamaz (R8).
- **Riskler ve takip:** Yükseltme aracının (`run0`/`sudo`) kendi yapılandırması
  bu sınırın dışındadır; `sweep` yalnızca sabit argv'yi garanti eder.
