# equipment-genealogy

[English](README.md)

İş makineleri için, alıcının kendisinin kontrol edebildiği ve kayda ne kadar güvenilebileceğini de
söyleyen bir bakım kaydı. Küçük bir Python örnek projesidir ve şunları yapar:

- **Parça geçmişi:** Hangi parça, hangi makinede, ne zaman ve kaç saat çalıştı?
- **İnternetsiz imzalanan kayıtlar:** Sahadaki tabletler kaydı çevrimdışı imzalar, sonra yükler.
  Sonradan yapılan değişiklik fark edilir.
- **Kanıt düzeyi:** Saatlerin ne kadarını makinenin kendisi ölçtü, hangi yenilemeyi ikinci bir kişi
  onayladı? Kanıt zayıfsa kalan ömür aralığı genişler.
- **Parça pasaportu:** Alıcı, filonun geri kalanını görmeden tek bir parçanın geçmişini ve bu
  geçmişten hiçbir kaydın çıkarılmadığını kontrol eder.

Bu bir kavram kanıtıdır ve sahte verilerle çalışır. Bakım kararı vermek için kullanmayın.

![Sonuç sayfası: kayıtlar sağlam değil, bir muayene imzalandıktan sonra değiştirilmiş](docs/dashboard.tr.png)

## Sağlam kayıt, doğru kayıt demek değildir

| Soru | Cevaplayabilir mi? |
|---|---|
| Tabletin imzaladığı kayıt bu mu? | Evet |
| Eksik veya yeri değişmiş kayıt var mı? | Evet |
| Kayıtlar sonradan değiştirildi veya silindi mi? | Evet, deftere işlenmiş olanlar için |
| Bakım gerçekten yapıldı mı? | **Hayır.** İkinci kişinin onayı yalnızca destekler |
| Sayaç doğru okundu mu? | **Kısmen.** Makine kendi sayacını imzalıyorsa yanlış yazılan saat ortaya çıkar |

"Defter", kayıtların özetinin yazıldığı ve işletmenin sonradan değiştiremediği dış kayıttır. Bir
blokzincir veya zaman damgası hizmeti olabilir. Bu projede yerine sıradan bir dosya kullanılır.

## Hangi hileler fark ediliyor?

`python src/attacks.py` küçük kayıtlar oluşturur, bunlarda 15 türlü hile yapar ve kaçının fark
edildiğini sayar. Her hile 20 kez denendiğinde:

| Hile | Yalnızca tabletler | Bağımsız kanıtla |
|---|---:|---:|
| Kaydı değiştirmek, silmek veya her şeyi yeniden imzalamak (6 tür) | 20 | 20 |
| Kayıtları deftere işlenmeden sondan silmek | **0** | **0** |
| Pasaportta kayıt değiştirmek, çıkarmak veya eskisini göstermek (3 tür) | 20 | 20 |
| Pasaporttan makinenin son sayaç okumasını çıkarmak | **0** | **0** |
| Muayeneye eski tarih atmak | 20 | 20 |
| Çalışma saatini düşük yazmak | **0** | 20 |
| Yapılmamış yenilemeyi imzalamak | **0** | 20 |
| Yapılmamış yenilemeyi bir suç ortağına onaylatmak | **0** | **0** |

Sayılar yalnızca bu hazır hileleri anlatır, gerçek hayattaki hilelerin tümünü değil.

## Deneyin

Python 3.11 veya üstü gerekir.

```
python -m pip install "cryptography>=42" "pytest>=8"
python src/sim.py --out demo
python src/verify.py demo
python src/dashboard.py demo --open
```

`sim.py` 12 ekskavatörün üç yıllık sahte bakım verisini üretir ve bir muayene kaydını gizlice
değiştirir. `verify.py` o kaydı bulur. `dashboard.py` sonucu Türkçe ve İngilizce bir sayfa olarak
açar.

Tek bir parçanın pasaportunu vermek ve kontrol etmek için:

```
python src/passport.py export demo HP-210-0002
python src/passport.py check demo/HP-210-0002.passport.json --ledger demo/ledger.jsonl
```

İlk komutu satıcı, ikincisini alıcı çalıştırır. Aynı şeyi `HP-210-0001` ile denerseniz program
pasaport vermez, çünkü o pompanın bir kaydı değiştirilmiştir.

## Daha fazlası

Mimari ve dosya listesi [README.md](README.md) içinde. Ayrıntılı belgeler İngilizcedir:
[veri modeli](docs/data-model.md), [sınırlar ve eksikler](docs/limitations.md).

Lisans: [MIT](LICENSE)
