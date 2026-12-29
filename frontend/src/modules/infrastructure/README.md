# Infrastructure frontend module

Bu klasör, Infrastructure Analysis arayüzünün tek sorumluluk alanıdır. Yeni Infrastructure ekranları ve modül içi yardımcılar burada tutulur; diğer modüllerin bileşenleri bu klasöre taşınmaz.

## Structure

- `InfrastructureWorkspace.tsx`: Ana uygulamaya bağlanan modül giriş noktası.
- `pages/`: Ana ekran ve analiz raporu sayfaları.
- `components/`: Infrastructure ekranlarına ait UI bileşenleri.
- `hooks/`: Analiz polling'i, sonuçları çekme ve modül içi yönlendirme hook'ları.
- `services/`: Yalnızca Infrastructure API istemcisi.
- `types/`: Backend Infrastructure API ve ortak modül sonucu tipleri.
- `lib/`: Alan adı doğrulama, puan açıklamaları, formatlama ve modül testleri.
- `styles/`: Yalnızca Infrastructure arayüzüne kapsamlanmış stiller.

## Boundaries

- Uygulama kabuğu ve modüller arası navigasyon `src/App.tsx` içinde kalır.
- Behavior ve diğer modüllerin dosyaları bu dizine taşınmaz.
- Infrastructure API çağrıları `services/api.ts` üzerinden yapılır; diğer modüllerin ortak servis dosyası kullanılmaz.
- Paylaşılan yeni bir UI bileşeni gerekiyorsa önce `src/shared/` gibi ortak bir alana alınması değerlendirilir; doğrudan başka modülün klasörüne konmaz.
- Modülün tüm testleri, ilgili mantık dosyalarının yanında `*.test.ts` / `*.test.tsx` olarak tutulur.
