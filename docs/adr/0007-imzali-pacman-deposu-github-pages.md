# ADR-0007: İmzalı pacman deposu GitHub Pages üzerinde yayınlanır

- **Durum:** Kabul edildi
- **Tarih:** 2026-12-02
- **İlgili:** ADR-0005, ADR-0006, `packaging/README.md`, `.github/workflows/repo.yml`

## Bağlam

AUR, otomatik hesap açma dalgası nedeniyle 2 Aralık 2026'da yeni kayıtları
durdurdu. Kayıt kapalıyken `sweep-cli` ve `sweep-cli-git` AUR'a gönderilemiyor;
elle kuyruk yok ve sıranın ne zaman açılacağı bilinmiyor. Bugünkü kurulum yolu
depoyu klonlayıp `makepkg -si` çalıştırmak, yani `pacman -S sweep-cli` ve
`pacman -Syu` ile güncelleme yok.

AUR dışındaki seçenekler sınırlı: Chaotic-AUR ve archlinuxcn gibi yardımcı
depolar paketi AUR'dan derliyor, yani AUR kaydı yine önkoşul. `crates.io` kapalı
(`publish = false`) ve `sweep` adı büyük olasılıkla alınmış. Geriye kendi pacman
deposu ve openSUSE Build Service kalıyor.

İkinci soru deponun imzalı olup olmayacağıydı. İmzasız depo
`SigLevel = Optional TrustAll` ile pacman'in doğrulamasını kapatır: tek güvence
HTTPS ve GitHub hesabının ele geçirilmemiş olmasıdır. İmzalı depo paketi ve
veritabanını PGP ile doğrular; karşılığında kullanıcıya bir kez anahtar ekleme,
maintainer'a anahtar üretme, saklama ve rotasyon yükü gelir.

## Değerlendirilen Seçenekler

1. **AUR'u beklemek** — maliyeti sıfır. Ama süre belli değil ve bu arada
   `pacman` ile kurulum yok.
2. **İmzasız kendi deposu** — kurulumu en kolayı; `TrustAll` kullanıcıya "bu
   URL'den gelen her şeyi kabul et" dedirtir. Sonradan imzalıya geçmek herkesin
   `pacman.conf`'unu düzeltmesini gerektirir.
3. **İmzalı kendi deposu (GitHub Pages)** — `pacman -S sweep-cli` çalışır,
   paket ve veritabanı doğrulanır, AUR'a gönderilecek PKGBUILD'ler aynı kalır.
   Bedeli anahtar yönetimi ve kullanıcıya iki komut.
4. **openSUSE Build Service** — imzalı depo verir, ama ayrı hesap, ayrı
   yapılandırma ve projenin zaten kullanmadığı bir servis.

## Karar

Üçüncü seçenek. Depo `https://ulaskizilay.github.io/sweep/repo/$arch` adresinde
yayınlanır. `V*` etiketinde `.github/workflows/repo.yml` tag'in PKGBUILD'ini bir
Arch konteynerinde derler, paketi ve veritabanını imzalar, sonuçları `repo`
dalına yazar. Pages, `site/` ile birlikte bu dalı yayınlar; iki iş akışı da aynı
composite action'ı kullanır ki birinde `_site/repo` unutulduğunda depo sessizce
kaybolmasın.

İmza anahtarı kişisel anahtardan ayrıdır ve parolalıdır. Özel anahtar ile parola
GitHub secret'larında tutulur. `makepkg --sign` ve `repo-add --sign` parolayı
parametre olarak almaz ve CI'da gpg-agent'a tty olmadan parola verilemez; bu
yüzden paket `gpg --detach-sign --pinentry-mode loopback --passphrase-file` ile,
veritabanı da `repo-add` sonrası aynı yöntemle imzalanır. `repo` dalına
`GITHUB_TOKEN` ile yapılan push yeni bir iş akışı tetiklemediği için Pages
yayını aynı iş akışının ikinci işinde yapılır.

## Sonuçlar

- **Olumlu:** `pacman -S sweep-cli` ve `pacman -Syu` çalışır; paket ve
  veritabanı imzalıdır; AUR açıldığında aynı PKGBUILD'ler gönderilir, depo
  alternatif kanal olarak kalır.
- **Olumsuz / ödünleşimler:** Kullanıcı anahtarı bir kez ekleyip yerel olarak
  güvenmeli. `repo` dalı her sürümde büyür (paket başına yaklaşık 1.5 MB; Pages
  sınırı 1 GB). İmza anahtarı CI'da durur, yani secret erişimi ayrı bir saldırı
  yüzeyidir.
- **Riskler ve takip:** Anahtar süresi dolmadan uzatılmalı; sızma durumunda yeni
  anahtar, yeni parmak izi duyurusu ve eski anahtarın iptali gerekir. Eski
  sürümlerin indirilebilmesi için `repo` dalı force-push ile değil artımlı
  güncellenir. aarch64 paketi gerekirse depoya ikinci mimari dizini eklenir.
