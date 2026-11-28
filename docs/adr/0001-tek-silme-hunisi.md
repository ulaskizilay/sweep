# ADR-0001: Silme tek bir doğrulanmış huniden geçer

- **Durum:** Kabul edildi
- **Tarih:** 2026-11-28
- **İlgili:** ADR-0002, ADR-0004, `docs/SAFETY.md`

## Bağlam

`sweep` kullanıcının diskini kalıcı olarak siler. `clean`, `purge`, `installer`,
`aur` ve çöp kutusu boşaltma gibi birden fazla komut aynı sonucu üretir: bir yol
diskten kalkar. Her komut kendi silme kodunu taşırsa, yirmi maddelik yol
politikasının bir kopyası zamanla asıl kopyadan ayrışır ve en zayıf kopya hangi
komutta denk gelirse orada delik açar. Doğrulamayı "geliştirici çağırmayı
hatırlarsa" çalışan bir kurala bırakmak da aynı sonucu verir.

## Değerlendirilen Seçenekler

1. **Her komut kendi silme kodunu taşır** — en esnek, en kısa vadeli. Doğrulama
   ve hata eşlemesi her komutta tekrar eder; biri güncellenmeyince sessizce
   zayıflar.
2. **Ortak bir yardımcı fonksiyon, doğrulamayı çağıran geliştiriciye bırakır** —
   tekrarı azaltır, ama `PlanItem` dışarıdan üretilebildiği sürece yanlış yol
   derleyiciden geçer.
3. **`PlanItem`'ın public constructor'ı yoktur; tek üretici `Plan::push`'tur ve
   o da önce `validate` çağırır. Silme tek `funnel` fonksiyonundadır.**

## Karar

Üçüncü seçenek. `PlanItem` alanları özeldir, `Plan::push` dışında örnek
üretilemez ve `Plan::push` doğrulamadan geçmeyen yolu reddeder. `funnel::apply`
programdaki tek silme yoludur: plan öğesi başına tek `unlinkat`, asla özyineleme
yok. Bu bir konvansiyon değil, tip düzeyinde bir garantidir; huniye doğrulanmamış
yol vermek `plan.rs` düzenlemeden mümkün değildir.

Aynı kararın doğal sonucu: `--dry-run` ile gerçek çalışma aynı planı ve aynı
`plan_hash`'i paylaşır, böylece önizlemenin gösterdiği şey ile silinen şey aynı
kimliğe sahiptir.

## Sonuçlar

- **Olumlu:** Doğrulama atlanamaz; dry-run/apply eşitliği test edilebilir bir
  sözleşme olur; yeni bir silme türü eklemek tek bir yerde denetlenir.
- **Olumsuz / ödünleşimler:** Her silme yolu plan üretmek zorundadır; tek
  seferlik "şu dosyayı sil" kısayolu bilinçli olarak yoktur. Çöp kutusuna
  taşıma (`analyze`, `uninstall`) `renameat2` kullanır ve huninin dışındadır,
  ama o da tek `trash` modülünde ve kendi guard'ından geçer.
- **Riskler ve takip:** Kontrol ile `unlinkat` arasında yaprak değişebilir
  (`SAFETY.md`, R1). Huni `dev`/`ino` ile yeniden doğrular ve üst dizini
  `RESOLVE_NO_SYMLINKS` ile açar; bu azaltır, sıfırlamaz.
