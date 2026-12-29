import type { AnalysisView, FindingView } from "../types/api.ts";

export interface FindingExplanation {
  heading: string;
  meaning: string;
  why: string;
  nextStep: string;
  kind: "risk" | "data" | "neutral";
  riskNote: string;
}

const EXPLANATIONS: Record<string, Omit<FindingExplanation, "riskNote">> = {
  DNS_NXDOMAIN: {
    heading: "Alan adı DNS kayıtlarında bulunamadı",
    meaning: "Bu sorguda alan adına karşılık gelen bir IP adresi bulunamadı. Bu nedenle sitenin sunucu altyapısı değerlendirilemedi.",
    why: "DNS hizmeti alan adı için “kayıt bulunamadı” yanıtı verdi. Alan adı yanlış yazılmış, süresi dolmuş veya henüz etkinleşmemiş olabilir.",
    nextStep: "Alan adının yazımını ve aktif olup olmadığını kontrol edin. Eminseniz daha sonra tekrar deneyin veya farklı bir DNS hizmetiyle doğrulayın.",
    kind: "data",
  },
  DNS_NO_ADDRESSES: {
    heading: "Alan adı için web sunucusu adresi bulunamadı",
    meaning: "Alan adı mevcut olabilir ancak bu sorguda web bağlantısında kullanılan IPv4 veya IPv6 adresi alınamadı.",
    why: "Alan adı A veya AAAA türünde bir IP kaydı döndürmedi. Başka DNS kayıtları bulunması mümkündür.",
    nextStep: "Alan adının DNS ayarlarında A/AAAA kayıtlarının bulunup bulunmadığını kontrol edin. Yalnızca e-posta için kullanılan alan adlarında bu durum normal olabilir.",
    kind: "data",
  },
  DNS_RESOLUTION_ERROR: {
    heading: "DNS sorgusu tamamlanamadı",
    meaning: "Alan adının hangi IP adreslerine yönlendiği öğrenilemedi. Bu nedenle altyapı hakkında güvenilir bir sonuca varılamıyor.",
    why: "DNS sunucusu yanıt vermemiş, zaman aşımı yaşanmış veya geçici bir bağlantı sorunu oluşmuş olabilir.",
    nextStep: "Bir süre sonra yeniden deneyin. Sorun sürerse farklı bir DNS hizmetiyle kontrol edin.",
    kind: "data",
  },
  ANALYSIS_TRUNCATED: {
    heading: "Çok sayıdaki IP adresinin tamamı incelenemedi",
    meaning: "Alan adı beklenenden fazla IP adresi döndürdü. Sistem güvenli sınır nedeniyle yalnızca bir bölümünü analiz etti.",
    why: "Analiz, tek bir alan adı için belirlenmiş IP inceleme sınırına ulaştı.",
    nextStep: "Sonucu tüm altyapıyı kapsıyormuş gibi yorumlamayın. Geniş kapsamlı inceleme gerekiyorsa IP listesi ayrıca kontrol edilmelidir.",
    kind: "data",
  },
  ASN_LOOKUP_FAILED: {
    heading: "Bazı IP adreslerinin ağ sahibi bulunamadı",
    meaning: "IP adresleri elde edildi ancak bunların bağlı olduğu ağ kuruluşu bilgisi her adres için alınamadı.",
    why: "IP'den ağ bilgisine yapılan sorguların bir kısmı hata verdi. Bu durum ağın kötü niyetli olduğunu göstermez.",
    nextStep: "Eksik ağ bilgilerini daha sonra yeniden sorgulayın. Sonuçları değerlendirirken veri eksikliğini göz önünde bulundurun.",
    kind: "data",
  },
  ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP: {
    heading: "Bir IP adresi için herkese açık ağ kaydı bulunamadı",
    meaning: "İnternete açık olması beklenen bir IP adresi için kullanılan ağ kaynağında yönlendirme kaydı bulunamadı.",
    why: "İlgili adres için IP'yi internette hangi ağın duyurduğunu gösteren kayıt alınamadı. Yeni bir ağ, geçici kaynak gecikmesi veya özel yönlendirme bunun nedeni olabilir.",
    nextStep: "Bu sonucu tek başına tehdit kabul etmeyin. IP adresini başka bir ağ kayıt kaynağından doğrulayın.",
    kind: "risk",
  },
  INCOMPLETE_ASN_METADATA: {
    heading: "Ağ bilgileri kısmen eksik",
    meaning: "IP adresinin bağlı olduğu ağ bulundu ancak ağ kaydındaki bazı açıklayıcı alanlar alınamadı.",
    why: "Kullanılan kaynak bazı alanları boş döndürdü. Eksik bilgiler tahmin edilmedi.",
    nextStep: "Eksik alanlar kritikse ağ sağlayıcısının kendi kayıtlarıyla veya ikinci bir kaynakla doğrulayın.",
    kind: "data",
  },
  INCONSISTENT_REGISTRY_METADATA: {
    heading: "Ağ kayıtlarında tutarsız bilgi var",
    meaning: "Ağ kaynağındaki bazı kayıt alanları beklenen biçimde değil. Bu nedenle söz konusu alanlar değerlendirmede kullanılmadı.",
    why: "Kayıt sistemi tanınmayan bir kayıt kurumu veya gelecekteki bir tahsis tarihi döndürdü.",
    nextStep: "Bu alanları kesin bilgi kabul etmeyin. Kaydı başka bir kaynak üzerinden doğrulayın.",
    kind: "data",
  },
  INFRA_PROFILE: {
    heading: "Alan adının ağ bağlantısı tanımlandı",
    meaning: "Alan adının yönlendiği IP adresleri ve bu adresleri duyuran ağlar hakkında temel bilgiler bulundu.",
    why: "DNS kayıtları ve ağ sahipliği bilgileri başarıyla toplandı.",
    nextStep: "Bu bilgi altyapının nasıl barındırıldığını anlamaya yarar. Tek başına güvenli veya zararlı olduğunu göstermez.",
    kind: "neutral",
  },
  NO_IPV6: {
    heading: "IPv6 bağlantı adresi bulunamadı",
    meaning: "Alan adı için IPv4 adresi bulundu ancak IPv6 adresi bulunmadı. Bu birçok web sitesinde görülen normal bir yapılandırmadır.",
    why: "DNS yanıtında IPv6 için kullanılan AAAA kaydı yer almıyordu.",
    nextStep: "IPv6 desteği özellikle isteniyorsa DNS ve sunucu yapılandırmasını kontrol edin. Aksi halde bu bulgu tek başına işlem gerektirmez.",
    kind: "neutral",
  },
  NO_IPV4: {
    heading: "IPv4 bağlantı adresi bulunamadı",
    meaning: "Alan adı için IPv6 adresi bulundu ancak IPv4 adresi bulunmadı. Bazı eski ağlar bu siteye erişemeyebilir.",
    why: "DNS yanıtında IPv4 için kullanılan A kaydı yer almıyordu.",
    nextStep: "Her tür ağdan erişim bekleniyorsa IPv4 desteği gerekip gerekmediğini kontrol edin. Bu bulgu tek başına zararlı faaliyet göstermez.",
    kind: "neutral",
  },
  MULTIPLE_ASNS: {
    heading: "Site birden fazla ağ sağlayıcısı kullanıyor",
    meaning: "Alan adı birden fazla bağımsız ağ üzerinden hizmet veriyor. Bu, yedeklilik veya farklı bölgelerde hizmet sunmak için kullanılabilir.",
    why: "Toplanan IP adresleri birden fazla ağ kuruluşuna ait görünüyor. CDN veya yük dengeleme kullanımı bunun yaygın nedenlerindendir.",
    nextStep: "Beklenen birden fazla sağlayıcı kullanımıysa işlem gerekmez. Beklenmeyen bir değişiklik varsa alan adı yöneticisiyle doğrulayın.",
    kind: "neutral",
  },
  MULTI_ORIGIN_ASN: {
    heading: "Bir ağ adresi birden fazla ağ tarafından duyuruluyor",
    meaning: "Aynı ağ aralığı birden fazla ağ kuruluşuyla ilişkilendirilmiş. Bu, çoklu bağlantı veya anycast gibi meşru yöntemlerde görülebilir.",
    why: "Ağ yönlendirme kaynağı aynı IP aralığı için birden fazla duyuru kaydetmiş.",
    nextStep: "Hizmet sağlayıcınızın bu yapıyı kullandığı biliniyorsa genellikle işlem gerekmez. Beklenmeyen bir durumsa ağ sağlayıcısına danışın.",
    kind: "neutral",
  },
  SHORT_DNS_TTL: {
    heading: "IP adresi bilgisi kısa süre önbellekte tutuluyor",
    meaning: "DNS kaydının yenilenme süresi kısa. Bu, adreslerin daha sık değiştirilebilmesini sağlar ve CDN veya yük dengeleme sistemlerinde yaygındır.",
    why: "DNS kaydının TTL değeri sistemin kısa süre eşiğinin altında kaldı.",
    nextStep: "Kısa süre tek başına risk değildir. Sık IP değişiminin beklenip beklenmediğini anlamak için geçmiş analizlerle karşılaştırın.",
    kind: "neutral",
  },
  RECENT_PREFIX_ALLOCATION: {
    heading: "Ağ adres aralığı yakın zamanda tahsis edilmiş",
    meaning: "IP adresinin bağlı olduğu ağ aralığı yakın tarihte tahsis edilmiş. Yeni kurulan meşru ağlarda da bu normaldir.",
    why: "Ağ kayıtlarında görülen en yeni tahsis tarihi, sistemdeki kontrol eşiğinden daha yakın.",
    nextStep: "Tahsis tarihini tek başına şüphe nedeni saymayın. Sağlayıcının kimliğini ve diğer bulguları birlikte değerlendirin.",
    kind: "neutral",
  },
  TRANSITION_OR_MAPPED_ADDRESS: {
    heading: "Geçiş amaçlı bir IPv6 adresi görüldü",
    meaning: "Bazı IPv6 adresleri IPv4 ile uyumluluk veya ağ geçişi için kullanılan özel biçimlerde.",
    why: "IP adresi 6to4, Teredo, NAT64 veya IPv4 ile eşlenmiş IPv6 türlerinden biri olarak sınıflandırıldı.",
    nextStep: "Eski veya özel ağ yapılandırması bekleniyorsa bu bilgi amaçlıdır. Beklenmiyorsa DNS kaydını ve ağ ayarlarını kontrol edin.",
    kind: "neutral",
  },
  NON_GLOBAL_IP_IN_PUBLIC_DNS: {
    heading: "Herkese açık DNS yanıtında özel ağ adresi görüldü",
    meaning: "İnternette doğrudan yönlendirilemeyen bir IP adresi, herkese açık DNS yanıtında yer aldı. Bu yanlış yapılandırma veya özel DNS düzeni kaynaklı olabilir.",
    why: "DNS yanıtındaki adres özel, yerel, test veya ayrılmış adres aralıklarından birinde.",
    nextStep: "Farklı bir DNS hizmetiyle yeniden sorgulayın. Sonuç aynıysa alan adının DNS ayarlarını kontrol edin. Bu bulgu tek başına saldırı kanıtı değildir.",
    kind: "risk",
  },
  NON_PUBLIC_ASN_ORIGIN: {
    heading: "IP adresi genel internete ait olmayan bir ağ numarasıyla eşleşti",
    meaning: "IP için bulunan ağ numarası genel internet yönlendirmesinde kullanılmaması beklenen bir sınıfta.",
    why: "Ağ kaynağı özel, ayrılmış veya test amaçlı bir ağ numarası bildirdi.",
    nextStep: "Sonucu ikinci bir BGP/ağ kaynağında doğrulayın. Doğrulanırsa ağ sağlayıcınızın yapılandırmasını inceleyin.",
    kind: "risk",
  },
  IP_OUTSIDE_REPORTED_PREFIX: {
    heading: "IP adresi bildirilen ağ aralığıyla uyuşmuyor",
    meaning: "Ağ kaynağının bildirdiği IP aralığı, sorgulanan adresi kapsamıyor. Bu veri tutarsızlığı doğrulanmalı.",
    why: "Kaynak yanıtındaki IP aralığı ile IP adresi birbiriyle eşleşmedi.",
    nextStep: "Bu kayda dayanarak kesin karar vermeyin. IP ve ağ aralığını ikinci bir kaynaktan kontrol edin.",
    kind: "risk",
  },
  NO_BASELINE: {
    heading: "Önceki analiz olmadığı için değişim karşılaştırılamadı",
    meaning: "Bu alan adı için elimizde karşılaştırma yapabileceğimiz eski bir analiz yok.",
    why: "Sistem ilk kez analiz yapıyor veya önceki analiz geçmişi bulunmuyor.",
    nextStep: "Değişimleri zaman içinde izlemek için aynı alan adını daha sonra tekrar analiz edin.",
    kind: "neutral",
  },
  DOMAIN_NO_LONGER_RESOLVES: {
    heading: "Alan adı önceki analize göre artık IP adresine çözümlenmiyor",
    meaning: "Önceki kontrolde IP adresi bulunan alan adı, bu kontrolde çözümlenemedi. Bu değişiklik tek başına kötü niyet göstermez.",
    why: "DNS yanıtı önceki kayıtla karşılaştırıldığında artık IP adresi döndürmedi.",
    nextStep: "Alan adının hâlâ aktif olduğunu ve DNS hizmetinde kesinti bulunmadığını kontrol edin. Bir süre sonra tekrar deneyin.",
    kind: "neutral",
  },
  ASN_SET_REPLACED: {
    heading: "Ağ sağlayıcısı önceki analize göre tamamen değişmiş",
    meaning: "Alan adının IP adreslerini duyuran ağ kuruluşları önceki kontrolden farklı. Bu, hosting veya CDN değişikliğinden kaynaklanabilir.",
    why: "Şimdiki ağ kayıtları ile önceki analizdeki ağ kayıtları arasında ortak ağ numarası bulunmadı.",
    nextStep: "Planlı bir taşıma veya CDN değişikliği yapıldıysa beklenen olabilir. Değişiklik beklenmiyorsa alan adı yöneticisiyle doğrulayın.",
    kind: "risk",
  },
  ASN_SET_CHANGED: {
    heading: "Kullanılan ağ sağlayıcılarının bir kısmı değişmiş",
    meaning: "Önceki analize kıyasla yeni ağ sağlayıcıları eklenmiş veya bazıları kaldırılmış.",
    why: "Aynı alan adının ağ kayıtlarında zaman içinde kısmi değişiklik görüldü. Yedeklilik veya sağlayıcı geçişi buna neden olabilir.",
    nextStep: "Beklenen CDN/hosting değişikliği olup olmadığını kontrol edin. Değişiklik beklenmiyorsa yeniden analiz edin.",
    kind: "neutral",
  },
  IP_ASN_MAPPING_CHANGED: {
    heading: "Aynı IP adresinin ağ sahibi bilgisi değişmiş",
    meaning: "Aynı IP adresi önceki analizde farklı bir ağ kuruluşuyla eşleşirken şimdi başka bir kuruluşla eşleşiyor.",
    why: "Ağ yönlendirme kayıtları iki analiz arasında farklı sonuç verdi. Kaynak güncellemesi veya yönlendirme değişikliği etkili olabilir.",
    nextStep: "Değişikliği başka bir BGP kaynağından doğrulayın. Tek bir kaynağın değişmesi kesin saldırı kanıtı değildir.",
    kind: "risk",
  },
  IP_ROTATION_SAME_NETWORK: {
    heading: "Sunucu IP adresi değişmiş ancak ağ aynı kalmış",
    meaning: "Alan adı farklı IP adresleri kullanmaya başlamış ancak adresler aynı ağ kuruluşu içinde kalmış.",
    why: "Önceki ve güncel IP listeleri farklı, fakat ağ sağlayıcısı bilgileri büyük ölçüde aynı.",
    nextStep: "CDN, yük dengeleme veya sunucu yenilemesi bekleniyorsa bu normal olabilir. Beklenmeyen değişiklikleri alan adı yöneticisiyle doğrulayın.",
    kind: "neutral",
  },
  IP_COUNT_CHANGE_LARGE: {
    heading: "Alan adının IP adresi sayısı belirgin biçimde değişmiş",
    meaning: "Önceki kontrole göre alan adının döndürdüğü IP adresi sayısı önemli ölçüde artmış veya azalmış.",
    why: "İki analizde elde edilen IP adreslerinin sayısı arasındaki fark belirlenen eşiği aştı.",
    nextStep: "CDN veya yük dengeleme ayarlarının değişip değişmediğini kontrol edin. Tek başına risk göstergesi değildir.",
    kind: "neutral",
  },
  IP_FAMILY_CHANGED: {
    heading: "IPv4 veya IPv6 desteği değişmiş",
    meaning: "Alan adının IPv4 veya IPv6 adreslerinden biri önceki analizden farklı olarak eklenmiş ya da kaybolmuş.",
    why: "İki analiz arasındaki A ve AAAA DNS kayıtları farklı.",
    nextStep: "DNS değişikliği planlıysa işlem gerekmez. Erişim sorunu yaşanıyorsa ilgili DNS kayıtlarını kontrol edin.",
    kind: "neutral",
  },
  TTL_SHARPLY_REDUCED: {
    heading: "DNS adres bilgisinin yenilenme süresi belirgin biçimde kısalmış",
    meaning: "DNS kayıtları daha sık yenilenecek şekilde ayarlanmış. Bu, trafik yönetimi veya altyapı geçişi için yapılabilir.",
    why: "Şimdiki TTL değeri önceki analizdeki değerden belirgin biçimde düşük.",
    nextStep: "Planlı bir DNS/CDN değişikliği varsa beklenen olabilir. Değişiklik bilinmiyorsa alan adı yöneticisiyle kontrol edin.",
    kind: "neutral",
  },
  NON_GLOBAL_IP_NEWLY_APPEARED: {
    heading: "Özel ağ adresi DNS yanıtında yeni ortaya çıktı",
    meaning: "Önceki analizde bulunmayan, genel internette yönlendirilemeyen bir IP adresi bu kez herkese açık DNS yanıtında görüldü.",
    why: "Güncel DNS kayıtları arasında özel veya ayrılmış adres aralığına düşen yeni bir adres var.",
    nextStep: "Farklı DNS hizmetiyle yeniden kontrol edin. Sonuç değişmiyorsa DNS yapılandırmasının yanlışlıkla iç ağ adresi yayınlamadığını doğrulayın.",
    kind: "risk",
  },
  FAST_FLUX_LIKE_PATTERN: {
    heading: "IP adresleri sık değişen bir örüntü gösteriyor",
    meaning: "Alan adı kısa aralıklarla farklı IP adresleri kullanmış. Bu bazı zararlı ağlarda görülebilir ancak CDN veya yük dengeleme sistemleri de benzer davranabilir.",
    why: "Zaman içindeki IP ve DNS değişimleri hızlı adres döngüsüne benzeyen bir örüntü oluşturdu.",
    nextStep: "Bu bulguyu tek başına zararlı site kararı olarak kullanmayın. Alan adı yaşı, içerik ve bağımsız tehdit kaynaklarıyla birlikte inceleyin.",
    kind: "risk",
  },
};

export function explainFinding(finding: FindingView): FindingExplanation {
  const mapped = EXPLANATIONS[finding.code];
  const fallbackKind = finding.category === "data_quality"
    ? "data"
    : finding.category === "indicator" || finding.category === "anomaly"
      ? "risk"
      : "neutral";
  const fallback: Omit<FindingExplanation, "riskNote"> = {
    heading: finding.title || "Altyapı bulgusu",
    meaning: finding.category === "data_quality"
      ? "Bu kayıt veri toplama veya veri bütünlüğüyle ilgilidir. Tek başına sitenin riskli olduğunu göstermez."
      : finding.category === "characteristic"
        ? "Bu kayıt sitenin ağ altyapısının nasıl çalıştığını anlatır; tek başına tehdit anlamına gelmez."
        : "Bu kayıt kontrol sırasında görülen ve gerekirse doğrulanması gereken bir işarettir.",
    why: finding.rationale,
    nextStep: "Bu bulguyu diğer sonuçlarla birlikte değerlendirin. Gerekirse teknik ayrıntıyı ve dayanak kayıtlarını inceleyin.",
    kind: fallbackKind,
  };
  const result = mapped ?? fallback;
  const riskNote = result.kind === "risk" && finding.severity !== "info"
    ? "Bu bulgu risk puanına katkı yapabilir; tek başına sitenin zararlı olduğunu kanıtlamaz."
    : "Bu bulgu bilgilendirme veya veri kalitesi amaçlıdır; tek başına risk puanını artırmaz.";
  return { ...result, riskNote };
}

export interface AssessmentSummary {
  headline: string;
  message: string;
  nextStep: string;
  tone: "positive" | "caution" | "neutral";
  riskFindingCount: number;
  confidenceText: string;
}

export function getAssessmentSummary(analysis: AnalysisView, findings: FindingView[] | null): AssessmentSummary {
  const items = findings ?? [];
  const riskFindingCount = items.filter((f) =>
    (f.category === "indicator" || f.category === "anomaly") && f.severity !== "info"
  ).length;

  if (analysis.status === "failed") {
    return {
      headline: "Analiz tamamlanamadı",
      message: analysis.error_message || "Analiz sırasında hata oluştu. Bu nedenle elde edilen veriler eksik olabilir.",
      nextStep: "Alan adını kontrol edin ve tekrar deneyin. Sorun sürerse sistem yöneticisine başvurun.",
      tone: "caution",
      riskFindingCount,
      confidenceText: "Analiz tamamlanmadığı için sonuca temkinli yaklaşın.",
    };
  }

  if (analysis.risk.score === null || analysis.risk.score === undefined) {
    return {
      headline: "Bu alan adı için yeterli altyapı verisi alınamadı",
      message: "IP adresi bilgisi elde edilemediği için risk puanı hesaplanmadı. Puanın olmaması sitenin güvenli veya zararlı olduğu anlamına gelmez.",
      nextStep: "Alan adının doğru yazıldığını ve aktif olduğunu kontrol edin. Daha sonra tekrar analiz edin.",
      tone: "neutral",
      riskFindingCount,
      confidenceText: "Yeterli veri bulunmadığı için bu değerlendirmeye güven düzeyi verilemiyor.",
    };
  }

  let headline: string;
  let message: string;
  let nextStep: string;
  let tone: AssessmentSummary["tone"];

  if (analysis.risk.score === 0) {
    headline = "Bu taramada puanlanan bir risk işareti bulunmadı";
    message = "İncelenen DNS, IP ve ağ kayıtlarında risk puanı oluşturan bir işaret tespit edilmedi. Bu olumlu bir sonuçtur; ancak sitenin tüm güvenlik yönlerinin kontrol edildiği veya tamamen güvenli olduğu anlamına gelmez.";
    nextStep = "Sonucu altyapı kontrolü olarak değerlendirin. Sitenin içeriği, yazılımı ve dosyaları bu analiz kapsamında incelenmez.";
    tone = "positive";
  } else {
    headline = "Altyapıda doğrulanması gereken risk işaretleri bulundu";
    message = "Risk puanı, bu analizde görülen işaretlerin önem derecesine göre hesaplanır. Bu puan sitenin zararlı olma olasılığı değildir ve tek başına kesin hüküm vermez.";
    nextStep = "Önce aşağıdaki risk işaretlerini ve dayanaklarını inceleyin. Beklenmeyen değişiklikleri alan adı veya ağ sağlayıcısıyla doğrulayın.";
    tone = "caution";
  }

  if (analysis.risk.assessment_status === "partial") {
    message += " Bazı ağ bilgileri alınamadığı için değerlendirme kısmi; eksik veri risk puanını artırmaz, sonucun güvenilirliğini azaltır.";
  }

  let confidenceText = "Bu puan sitenin güvenliğini değil, analizin dayandığı verinin yeterliliğini anlatır.";
  if (analysis.confidence.score === null || analysis.confidence.score === undefined) {
    confidenceText = "Veri güvenilirliği ayrıca hesaplanamadı.";
  } else if (analysis.confidence.score < 40) {
    confidenceText = "Veri kapsamı sınırlı. Bu sonuca dayanarak kesin karar vermeyin; eksik kayıtları doğrulamak gerekir.";
  } else if (analysis.confidence.score < 70) {
    confidenceText = "Verinin bir bölümü mevcut ancak bazı alanlar eksik veya karşılaştırma sınırlı. Sonucu başka bilgilerle birlikte değerlendirin.";
  } else {
    confidenceText = "Toplanan veriler bu analiz için büyük ölçüde yeterli görünüyor. Yine de bu, sitenin tüm güvenlik yönlerinin doğrulandığı anlamına gelmez.";
  }

  return { headline, message, nextStep, tone, riskFindingCount, confidenceText };
}

export function plainCategoryLabel(category: string | null): string {
  switch (category) {
    case "data_quality": return "Veri toplama bilgisi";
    case "characteristic": return "Altyapı özelliği";
    case "indicator": return "Doğrulanması gereken işaret";
    case "anomaly": return "Zaman içindeki değişim";
    default: return "Diğer bulgu";
  }
}

export function plainRuleLabel(code: string): string {
  return EXPLANATIONS[code]?.heading ?? code.replace(/_/g, " ").toLocaleLowerCase("tr-TR");
}
