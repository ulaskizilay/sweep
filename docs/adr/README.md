# Mimari Karar Kayıtları

Bu klasör `sweep` için alınmış mimari kararları tutar. Kayıtların çoğu geriye
dönük yazıldı: karar kodda zaten uygulanmıştı ve gerekçesi kod yorumlarına,
`docs/SAFETY.md` ile `packaging/README.md` içine dağılmıştı. Amaç, aylar sonra
"bu neden böyle?" sorusunun cevabını kodun yanında bulmak.

| No | Karar | Durum |
|---|---|---|
| [0001](0001-tek-silme-hunisi.md) | Silme tek bir doğrulanmış huniden geçer | Kabul edildi |
| [0002](0002-openat2-ile-symlink-guvenli-gezinme.md) | Dizin tutamaçları `openat2` ile symlink takip etmeden açılır | Kabul edildi |
| [0003](0003-btrfs-ve-snapshotlar-yalnizca-raporlanir.md) | btrfs ve snapshot ailesi yalnızca raporlanır | Kabul edildi |
| [0004](0004-ayricalik-yukseltmesi-ikinci-surec.md) | Ayrıcalık yükseltmesi ikinci süreç ve sabit argv ile yapılır | Kabul edildi |
| [0005](0005-paket-kaynagi-tag-tarball.md) | Paket kaynağı tag tarball'ıdır, release arşivi değil | Kabul edildi |
| [0006](0006-iki-ayri-paket-sweep-cli-ve-git.md) | `sweep-cli` ve `sweep-cli-git` ayrı paketlerdir | Kabul edildi |
| [0007](0007-imzali-pacman-deposu-github-pages.md) | İmzalı pacman deposu GitHub Pages üzerinde yayınlanır | Kabul edildi |
| [0008](0008-yetim-onbellek-icin-cope-tasima-komutu.md) | Yetim uygulama önbellekleri ayrı `orphans` komutuyla Trash'e taşınır | Kabul edildi |

## Yeni kayıt ekleme

1. Klasördeki en büyük numaranın bir fazlasını al: `NNNN-kisa-baslik.md`.
2. Dosya adı küçük harf, tiresiz Türkçe karakter ve yalnızca `a-z`, `0-9`, `-`
   içerir.
3. İçerik Türkçe yazılır; başlık, durum, tarih ve dört bölüm korunur.
4. Bir karar değişirse eski kaydın yalnızca durum satırı
   `Yerini aldı → ADR-NNNN` olur; içeriği değiştirilmez.
