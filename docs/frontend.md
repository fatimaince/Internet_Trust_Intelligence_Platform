# Frontend (React + TypeScript + Vite)

## Çalıştırma
```powershell
cd frontend
copy .env.example .env          # API_KEY = backend/.env içindeki ile AYNI değer
npm install
npm run dev                      # http://localhost:5173  (backend: uvicorn app.main:app --port 8000)
npm run typecheck                # tsc --noEmit
npm test                         # vitest (mantık testleri)
npm run test:logic               # yalnızca Node ≥ 22.6 ile, bağımlılık kurmadan mantık testleri
npm run build                    # tsc + vite build
```
`python -m scripts.verify_setup` (backend klasöründe) `frontend/.env` içindeki anahtarın backend ile eşleşip eşleşmediğini de kontrol eder.

## Ekranlar
- **Ana sayfa** (`#/`): alan adı giriş formu (istemci ön doğrulaması + URL'den alan adı önerisi) ve analiz geçmişi.
- **Analiz sayfası** (`#/analysis/<id>`): durum yoklama (geri çekilmeli, geçici hatalara dayanıklı), Risk ve Güven skorları (ayrı paneller),
  ve sekmeler: **Özet** (öne çıkan bulgular, skor dökümü, veri kalitesi), **Bulgular** (önem/kategori/anomali/metin filtreleri, gerekçe, dayanak),
  **Kanıtlar** (kaynak özeti, kaynak filtresi, ham veri), **IP / ASN** (tablo), **Ortak görünüm** (`ModuleResult` sözleşmesi).

## Tasarım kararları
- **Ek bağımlılık yok:** yönlendirme `#` tabanlı küçük bir yönlendirici ile yapılır (react-router/state kütüphanesi eklenmedi).
- **API anahtarı tarayıcıya girmez:** `vite.config.ts` içindeki proxy `X-API-Key` başlığını sunucu tarafında ekler; anahtar `VITE_` ile başlamayan
  bir değişkendedir ve pakete dahil edilmez (testle doğrulandı: istemci başlık göndermez, paket anahtar içermez). Bu **yalnızca geliştirme/demo içindir**;
  `vite build` çıktısı statik sunulursa proxy yoktur. Gerçek dağıtım için kullanıcı girişi (ör. Supabase Auth/JWT) veya bir backend-for-frontend gerekir
  ve ortak sistemin kimlik doğrulama kararıyla birleştirilmelidir (`docs/api.md`).
- **`null` skor "güvenli" değildir:** risk skoru `null` ise "Değerlendirilemedi" gösterilir, ölçer çizilmez ve "güvenli anlamına gelmez" uyarısı verilir; `0` ise geçerli bir skordur.
- **Risk ve Güven ayrı paneller** ve her biri neyi ölçtüğünü açıklar; skorlar iki ondalık haneye kadar gösterilir (backend ile aynı).
- **Registry ülkesi konum değildir:** sütun "Registry ülkesi*" olarak etiketlenir ve dipnotla açıklanır.
- **Erişilebilirlik:** etiketli form alanları (`htmlFor`), `aria-invalid`/`aria-describedby`, `role="alert"`/`status` ve `aria-live` bölgeleri,
  klavye ile gezilebilen sekmeler (Ok tuşları, Home/End), renkten bağımsız metin etiketli rozetler, açık/koyu tema (`prefers-color-scheme`), mobil uyumlu tablolar.
- **Hata mesajları Türkçe ve eyleme yönelik:** ağ hatası → backend'i başlat; 401 → `frontend/.env` anahtarı; 429 → `Retry-After` süresi; vb. (`src/lib/errors.ts`).

## Yapı
```
src/lib/        saf mantık (API istemcisi, polling, biçimlendirme, skor açıklamaları, filtreler, doğrulama, yönlendirme) + *.test.ts
src/hooks/      useAsync, useAnalysisPolling, useAnalysisResults, useHashRoute
src/components/ ScoreCard, FindingsList, EvidenceList, NetworkTable, Tabs, SharedResultView, ...
src/pages/      HomePage, AnalysisPage
src/types/      api.ts (backend şemaları), integration.ts (ModuleResult sözleşmesi)
```
Ortak sonuç ekranı: `SharedResultView` yalnızca `ModuleResult` sözleşmesine dayanır; diğer modüller aynı sözleşmeyle bu bileşeni kullanabilir.

## Doğrulama durumu (bu geliştirme ortamında)
Doğrulananlar: 42 mantık testi (Node), tüm `src` için katı `tsc` (React tip tanımları taklit edilerek), `esbuild` paketi ve Chromium'da gerçek
tarayıcıyla uçtan uca çalıştırma (46 kontrol: doğrulama, yoklama, skorlar, sekmeler, filtreler, kanıtlar, NXDOMAIN/başarısız/hata durumları, klavye,
konsol temizliği, mobil taşma, anahtarın tarayıcıdan gönderilmemesi). Tarayıcı testi, backend servis katmanının ürettiği **gerçek yanıt biçimleriyle** çalıştırıldı.
Doğrulanmayanlar: `npm install`, `vite build`, `vitest` ve gerçek `@types/react` ile tip kontrolü (ortamda paket kurulamadı) ve canlı backend ile HTTP üzerinden çalıştırma.
Bunları kendi bilgisayarınızda `npm run typecheck`, `npm test`, `npm run build` ve `python -m scripts.api_smoke` ile doğrulayın.
