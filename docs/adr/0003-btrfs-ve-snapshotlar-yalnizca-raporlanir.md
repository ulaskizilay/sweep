# ADR-0003: btrfs ve snapshot ailesi yalnızca raporlanır

- **Durum:** Kabul edildi
- **Tarih:** 2026-11-28
- **İlgili:** ADR-0001, `docs/SAFETY.md` (bölüm 9 ve R3)

## Bağlam

Copy-on-write dosya sistemlerinde (btrfs, zfs, bcachefs, nilfs2) bir dosyanın
`st_blocks` değeri, snapshot veya reflink ile paylaşılan blokları sayar. Böyle
bir dosyayı silmek hiç yer açmayabilir; snapshot'ın atasında silmek ise geri
dönüş noktasını yok edebilir. "Eski ve büyük" olmak, bir snapshot'ın artık
kullanılmadığını kanıtlamaz.

## Değerlendirilen Seçenekler

1. **Yaş/eşik kuralıyla sil** — basit, ama yanlış soruyu yanıtlar: dosyanın
   yaşı snapshot'ın durumu hakkında hiçbir şey söylemez.
2. **Snapshot üyeliğini ioctl ile tespit edip yalnızca dışarıdakileri sil** —
   btrfs'e özgü, taşınabilir bir "şu an snapshot içinde mi" API'si yok; zfs ve
   bcachefs için ayrı uygulamalar gerekir ve yanlış tarafı seçmek geri dönüşü
   olmayan bir hata olur.
3. **Aileyi hiç silme; ölçülen gerçekle raporla** — yer açma iddiasında
   bulunmaz, kullanıcıya ne olduğunu söyler.

## Karar

Üçüncü seçenek. `fs_facts` dosya sistemini mount tablosundan ölçer, CoW ailesini
ve bilinen snapshot dizinlerini (`/.snapshots`, `@@snapshots`, `/timeshift`,
`/var/lib/timeshift` ve mount başına karşılıkları) tanır. Snapshot içindeki bir
yol `snapshot_path` gerekçesiyle reddedilir. CoW üzerindeki raporlar "freed"
demez, **"accounted"** der ve kural kökü CoW üzerindeyse bunu ayrıca not eder.

## Sonuçlar

- **Olumlu:** Geri dönüş noktası asla `sweep` yüzünden kaybolmaz; kullanıcıya
  "yer açıldı" diye yanlış bir sayı gösterilmez.
- **Olumsuz / ödünleşimler:** btrfs kullanıcısı için temizlenebilir alanın bir
  kısmı elinin altında kalır. Bu bilinçli bir maliyettir: snapshot yönetimi
  `sweep`'in değil, kullanıcının ve `snapper`/`timeshift` araçlarının işidir.
- **Riskler ve takip:** Snapshot tespiti isim tabanlıdır (`SAFETY.md`, R3).
  Farklı adlandırılmış bir snapshot dizini tanınmayabilir; bu durumda koruma
  kaybolmaz, çünkü silme yalnızca katalogdaki köklerde olur ve yeni bir kök
  eklemek ayrı bir karardır.
