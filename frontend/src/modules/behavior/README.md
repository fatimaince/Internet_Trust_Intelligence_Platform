# Behavior Analysis

Ortak uygulama `index.ts` üzerinden `BehaviorWorkspace` bileşenini açar.
`initialTarget` Dashboard girdisini veya seçilmiş alan adını önceden doldurur.
Kullanıcı formu gönderene kadar HTTP analizi başlatılmaz.

## Dosya sorumlulukları

- `BehaviorWorkspace.tsx` formu, doğrulamayı, bekleme ve tekrar deneme durumlarını yönetir.
- `components/RiskSummary.tsx` sunucunun puanını, katkılarını ve kayıt durumunu gösterir.
- `components/HttpMetrics.tsx` HTTP ölçümlerini ve başlıkları gösterir.
- `components/ResponseDetails.tsx` teknik kimlikleri ve varsa yönlendirme zincirini gösterir.
- `components/FindingsList.tsx` özgün yanıtı değiştirmeden katkısı yüksek bulguları öne alır.
- `lib/format.ts` süre, tarih ve adres gösterimini düzenler.
- `services/api.ts` ve `types/api.ts` modülün HTTP çağrısını ve yanıt tiplerini tanımlar.
- `styles/behavior.css` yalnızca Behavior görünümünü hedefler.

## Entegrasyon

İstekler ortak `src/services/api.ts` içindeki request üzerinden gönderilir.
Kimlik doğrulama proxy katmanında kalır. Modül tarayıcıda anahtar veya UUID üretmez.
`analyzeBehavior(target, assessmentId)` ikinci parametre verilirse aynı UUID’yi
`assessment_id` olarak gönderir. Orchestrator hazır olduğunda yalnızca aynı hedefe
ait UUID kullanılmalı, kullanıcı hedefi değiştirdiğinde önceki ilişki bırakılmalıdır.
Bağımsız çağrılarda bu alan gönderilmez. Sunucu mevcut bağımsız akışı uygular.

Puan sunucudan gelir. Eksik puan sıfıra çevrilmez. Toplama ve kayıt durumları
ayrı gösterilir. Kimlikler teknik ayrıntılarda bulunur. Ham hata mesajı ekrana basılmaz.

Frontend dizininde `npm test -- modules/behavior` modül testlerini,
`npm test -- App.test.tsx` ortak menü ve hedef aktarımı testlerini çalıştırır.
