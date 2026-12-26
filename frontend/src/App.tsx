import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import {
  AnalysisView, EvidenceResponse, Finding, NetworkIp, getAnalyses, getAnalysis,
  getDatabaseHealth, getEvidence, getFindings, getHealth, getNetwork, startAnalysis,
} from "./services/api";
import "./styles.css";

type Tab = "overview" | "findings" | "evidence" | "network";
const activeStatuses = new Set(["pending", "running"]);
const formatDate = (value?: string | null) => value ? new Date(value).toLocaleString("tr-TR") : "—";
const scoreText = (value: number | null | undefined) => value == null ? "—" : `${Math.round(value)} / 100`;
const label = (value?: string | null) => {
  if (!value) return "Bilinmiyor";
  const translations: Record<string, string> = {
    low: "Düşük",
    medium: "Orta",
    high: "Yüksek",
    critical: "Kritik",
    info: "Bilgi",
    assessed: "Tamamlandı",
    partial: "Kısmi değerlendirme",
    not_assessable: "Değerlendirilemedi",
    not_assessed: "Değerlendirilmedi"
  };
  return translations[value] || value.replace(/_/g, " ");
};
type FindingGuide = {
  title: string;
  meaning: string;
  why: string;
  next: string;
};

const findingGuides: Record<string, FindingGuide> = {
  INFRA_PROFILE: {
    title: "Sitenin internet altyapısı",
    meaning: "Bu bilgi, sitenin internette hangi ağ ve barındırma altyapısı üzerinden hizmet verdiğini özetler. Cloudflare gibi CDN hizmetleri siteleri hızlandırmak ve trafiği dağıtmak için yaygın kullanılır.",
    why: "Sitenin IP adresleri ve bu adresleri duyuran ağlar incelendi. Bu, altyapının nasıl kurulduğunu anlamamıza yardımcı olur; tek başına tehlike işareti değildir.",
    next: "Bu bilgi için işlem yapmanız gerekmiyor. Beklemediğiniz bir altyapı değişikliği görürseniz site yöneticinizle doğrulayın."
  },
  NO_BASELINE: {
    title: "Karşılaştırma yapacak eski kayıt yok",
    meaning: "Bu alan adı için karşılaştırmaya uygun, daha önce tamamlanmış bir tarama bulunamadı. Bu nedenle altyapının zaman içinde değişip değişmediğini henüz söyleyemiyoruz.",
    why: "Değişimleri anlayabilmek için bugünkü sonuçları geçmişteki sonuçlarla karşılaştırmamız gerekir. İlk taramada karşılaştırma kaydı olmaması normaldir.",
    next: "Şu an için bir işlem gerekmiyor. Daha sonra yeniden analiz yaptığınızda yeni sonuç önceki kayıtla karşılaştırılabilir."
  },
  NO_IPV6: {
    title: "IPv6 adresi bulunamadı",
    meaning: "Site internet adresi olarak IPv4 kullanıyor; bu taramada IPv6 adresi alınamadı. Yalnızca IPv4 kullanmak internette yaygın bir durumdur.",
    why: "Alan adının IPv4 ve IPv6 adresleri ayrı ayrı sorgulandı. IPv4 yanıtı geldi ancak IPv6 yanıtı gelmedi.",
    next: "Bu durum tek başına güvenlik sorunu değildir. Siteye erişebiliyorsanız yalnızca bu bulgu nedeniyle değişiklik yapmanız gerekmez."
  },
  NO_IPV4: {
    title: "IPv4 adresi bulunamadı",
    meaning: "Bu alan adı için IPv6 adresi bulundu ancak IPv4 adresi alınamadı. Bazı eski ağlar veya cihazlar yalnızca IPv4 ile çalışabilir.",
    why: "Alan adının IPv4 ve IPv6 adresleri ayrı ayrı kontrol edildi.",
    next: "Sitenin farklı cihaz ve ağlardan erişilebilir olup olmadığını kontrol edin. Bu bulgu tek başına kötü niyet göstergesi değildir."
  },
  SHORT_DNS_TTL: {
    title: "İnternet adresi bilgisi kısa süre saklanıyor",
    meaning: "DNS kayıtlarının cihazlar ve internet servisleri tarafından önbellekte tutulma süresi kısa. Bu, adres değişikliklerinin daha hızlı yayılmasını sağlar.",
    why: "Tespit edilen DNS kayıtlarının saklama süresi kısa bulundu. Siteler bunu trafik dağıtımı, CDN veya kesintiye karşı hızlı geçiş için kullanabilir.",
    next: "Tek başına risk işareti değildir; şu an için işlem yapmanız gerekmez. Sık IP değişimleri varsa geçmiş taramalarla birlikte değerlendirilmelidir."
  },
  DNS_NXDOMAIN: {
    title: "Alan adı için internet adresi bulunamadı",
    meaning: "DNS sorgusu bu alan adı için bir kayıt bulamadı. Alan adı henüz açılmamış, süresi dolmuş veya DNS tarafında geçici bir sorun yaşıyor olabilir.",
    why: "Alan adının internetteki adres kayıtları sorgulandı ancak yanıt olarak böyle bir alan adı bulunamadığı bildirildi.",
    next: "Alan adının doğru yazıldığını kontrol edin ve daha sonra tekrar deneyin. Bu sonuç tek başına sitenin güvenli veya zararlı olduğunu göstermez."
  },
  DNS_NO_ADDRESSES: {
    title: "Web sunucusuna yönlendiren adres bulunamadı",
    meaning: "Alan adı DNS'te mevcut, ancak web sitesi için kullanılan IP adresleri alınamadı. Alan adı e-posta gibi başka hizmetler için yine de kullanılıyor olabilir.",
    why: "Web altyapısını incelemek için gereken IPv4 veya IPv6 adresi bulunamadı.",
    next: "Bir süre sonra tekrar deneyin. IP adresi bulunmadan sitenin altyapısı hakkında kesin değerlendirme yapılamaz."
  },
  DNS_RESOLUTION_ERROR: {
    title: "Alan adının adresi sorgulanamadı",
    meaning: "DNS sorgusu sırasında zaman aşımı veya geçici bir sunucu hatası oluştu. Bu nedenle sitenin altyapısı tam olarak incelenemedi.",
    why: "Adres sorgusu beklenen yanıtı vermedi; bu, sitenin kendisinden veya kullanılan DNS hizmetinden kaynaklanabilir.",
    next: "Daha sonra tekrar deneyin. Sonuç alınamazsa farklı bir internet bağlantısından da kontrol edin. Bu hata tek başına risk bulgusu değildir."
  },
  ANALYSIS_TRUNCATED: {
    title: "Çok sayıda adres bulundu, hepsi incelenemedi",
    meaning: "Alan adı çok sayıda IP adresi döndürdü. Sistem, belirlenen güvenli sınır nedeniyle bunların yalnızca bir bölümünü analiz etti.",
    why: "Analiz edilen kayıtlar tüm adresleri temsil etmeyebilir.",
    next: "Sonucu kısmi kabul edin. Tam değerlendirme için analiz sınırının ve toplama kapasitesinin gözden geçirilmesi gerekir."
  },
  ASN_LOOKUP_FAILED: {
    title: "Bazı adreslerin ağ sahibi bulunamadı",
    meaning: "Bir veya daha fazla IP adresinin hangi internet ağına ait olduğu bilgisi alınamadı. Bu, eksik bilgi demektir; doğrudan tehlike göstergesi değildir.",
    why: "Ağ sağlayıcısı kayıtlarını sorgulayan kaynak bu adresler için yanıt vermedi.",
    next: "Sonucu temkinli değerlendirin ve daha sonra tekrar deneyin. Eksik ağ bilgisi, sonucun güvenilirlik puanını düşürebilir."
  },
  ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP: {
    title: "Bir IP adresi için ağ kaydı doğrulanamadı",
    meaning: "İnternette herkese açık olması beklenen bir IP adresi için kullanılan kaynakta ağ duyurusu bulunamadı. Yeni kayıtlar veya kaynak gecikmesi buna neden olabilir.",
    why: "IP adresinin hangi ağ tarafından internete duyurulduğu bilgisi sorgulandı, ancak kaynak eşleşen kayıt döndürmedi.",
    next: "Bu bilgiyi farklı bir ağ kayıt kaynağıyla tekrar doğrulayın. Tek başına kötü niyet kanıtı değildir."
  },
  INCOMPLETE_ASN_METADATA: {
    title: "Ağ sağlayıcısı bilgilerinin bazı bölümleri eksik",
    meaning: "IP adresinin bağlı olduğu ağ bulundu ancak bu ağa ilişkin bazı kayıt alanları alınamadı.",
    why: "Kullanılan kayıt kaynağı tüm bilgileri sağlamadı. Eksik alanlar tahmin edilerek doldurulmadı.",
    next: "Eksik bilgiler tamamlanana kadar sonucu temkinli yorumlayın. Daha sonra tekrar kontrol edebilirsiniz."
  },
  INCONSISTENT_REGISTRY_METADATA: {
    title: "Ağ kayıtlarında tutarsız bilgi var",
    meaning: "Ağ kayıt kaynağından gelen bazı bilgiler beklenen biçimde değil. Bu, kaynak verisindeki bir hatadan veya güncellik sorunundan kaynaklanabilir.",
    why: "Kayıt sistemi tanımadığı bir kayıt kurumu veya beklenmeyen bir tarih bilgisi döndürdü.",
    next: "Bu sonucu tek başına risk olarak yorumlamayın. Başka bir güvenilir ağ kayıt kaynağından doğrulama yapılması gerekir."
  },
  MULTIPLE_ASNS: {
    title: "Site birden fazla internet ağı kullanıyor",
    meaning: "Sitenin adresleri birden fazla internet ağı üzerinden duyuruluyor. Bu, yedeklilik, farklı sağlayıcılar veya CDN kullanımı nedeniyle yapılabilir.",
    why: "Alan adına ait IP adresleri birden fazla ağ işletmecisiyle eşleşti.",
    next: "Bu durum yaygın bir altyapı tercihidir ve tek başına risk oluşturmaz. Beklenmeyen değişimler varsa geçmiş analizlerle karşılaştırın."
  },
  MULTI_ORIGIN_ASN: {
    title: "Bir ağ adresi birden fazla ağ tarafından duyuruluyor",
    meaning: "Aynı IP ağı birden fazla işletmeci tarafından internete duyuruluyor. Bu, ağların yedekli çalışması için kullanılan bir yöntem olabilir.",
    why: "Ağ kayıtlarında aynı adres aralığı için birden fazla duyuru kaynağı görüldü.",
    next: "Tek başına risk göstergesi değildir. Beklenmeyen bir durumsa ağ sağlayıcısından doğrulama isteyin."
  },
  RECENT_PREFIX_ALLOCATION: {
    title: "IP adres aralığı yakın zamanda tahsis edilmiş",
    meaning: "Kullanılan IP adres aralığının kayıt tarihi yakın. Yeni ağlar ve yeni hizmetler için bu normal olabilir.",
    why: "Ağ kayıt kaynağındaki tahsis tarihi, sistemin belirlediği yakın tarih sınırının içinde kaldı. Bu tarih sitenin açılış tarihi değildir.",
    next: "Bu bilgi tek başına risk oluşturmaz. Alan adının ne zamandır kullanıldığını anlamak için başka kayıtlar incelenmelidir."
  },
  TRANSITION_OR_MAPPED_ADDRESS: {
    title: "Özel bir geçiş türünde IP adresi görüldü",
    meaning: "Adreslerden biri farklı IP sürümleri arasında uyumluluk sağlamak için kullanılan özel bir biçimde. Bu, eski veya özel ağ yapılandırmalarında görülebilir.",
    why: "DNS yanıtlarında geçiş veya eşlenmiş adres biçimi tespit edildi.",
    next: "Bu tek başına saldırı göstergesi değildir. Beklenmeyen bir yapılandırmaysa site yöneticisinin kontrol etmesi yararlı olur."
  },
  NON_GLOBAL_IP_IN_PUBLIC_DNS: {
    title: "Herkese açık DNS yanıtında özel ağ adresi görüldü",
    meaning: "İnternetten doğrudan erişilmesi beklenen bir alan adı, yalnızca kurum içi ağlarda kullanılan bir IP adresi döndürdü. Yanlış DNS ayarı veya kurum içi DNS kullanımı buna neden olabilir.",
    why: "Dönen IP adresi genel internette yönlendirilebilen adres aralığında değil.",
    next: "Bu alan adının herkese açık olması bekleniyorsa farklı bir DNS hizmetiyle tekrar kontrol edin ve DNS ayarlarını inceleyin."
  },
  NON_PUBLIC_ASN_ORIGIN: {
    title: "IP adresinin ağ kaydı herkese açık bir ağla eşleşmiyor",
    meaning: "IP adresinin duyurulduğu ağ kaydı genel internet ağları için beklenen sınıfta değil. Özel ağ kullanımı veya kayıt tutarsızlığı söz konusu olabilir.",
    why: "Ağ kayıt kaynağındaki sınıflandırma, genel kullanıma açık ağ sınıfıyla eşleşmedi.",
    next: "Ağ sağlayıcısının resmi kayıtları ve başka bir BGP kaynağıyla doğrulama yapın. Tek bir kaynakla kesin hüküm vermeyin."
  },
  IP_OUTSIDE_REPORTED_PREFIX: {
    title: "IP adresi bildirilen ağ aralığıyla uyuşmuyor",
    meaning: "Kayıt kaynağının bildirdiği IP aralığı, incelenen adresi kapsamıyor. Bu bir veri tutarsızlığı olabilir.",
    why: "IP adresi ile ağ kaynağının bildirdiği adres aralığı birbiriyle eşleşmedi.",
    next: "Bu adresin ağ sahibini başka bir güvenilir kaynakla doğrulayın. Doğrulama yapılana kadar bu kayda temkinli yaklaşın."
  },
  DOMAIN_NO_LONGER_RESOLVES: {
    title: "Site daha önce açılıyordu, şimdi adresi bulunamıyor",
    meaning: "Önceki taramada IP adresi bulunan alan adı bu taramada DNS üzerinden çözümlenemedi. Alan adı ayarı değişmiş, süresi dolmuş veya geçici sorun yaşıyor olabilir.",
    why: "Bugünkü DNS sonucu, geçmişte kaydedilen sonuçtan farklı.",
    next: "Değişiklik beklenmiyorsa alan adı sahibinden veya DNS sağlayıcısından doğrulama alın. Farklı bir DNS hizmetiyle tekrar kontrol edin."
  },
  ASN_SET_REPLACED: {
    title: "Sitenin ağ sağlayıcısı tamamen değişmiş görünüyor",
    meaning: "Önceki taramada görülen ağ sağlayıcıları ile bugünkü sağlayıcılar tamamen farklı. Bu, hosting veya CDN değişikliği gibi normal bir taşıma işlemi olabilir.",
    why: "İki tarama arasında ortak bir ağ sağlayıcısı kaydı bulunmadı.",
    next: "Site sahibi böyle bir taşıma planlamadıysa değişikliği doğrulayın. Bu bulgu tek başına saldırı kanıtı değildir."
  },
  ASN_SET_CHANGED: {
    title: "Sitenin kullandığı ağ sağlayıcılarından bazıları değişmiş",
    meaning: "Önceki taramaya göre yeni ağ sağlayıcıları eklenmiş veya bazıları artık görünmüyor. CDN ve yedeklilik ayarları bunu oluşturabilir.",
    why: "Bugünkü ağ kayıtları geçmiş taramayla kısmen farklı.",
    next: "Beklenen bir altyapı değişikliği olup olmadığını kontrol edin. Tanınmayan bir değişiklikse site yöneticisiyle doğrulayın."
  },
  IP_ASN_MAPPING_CHANGED: {
    title: "Bir IP adresinin bağlı olduğu ağ değişmiş görünüyor",
    meaning: "Aynı IP adresi önceki taramada farklı bir ağla, bu taramada başka bir ağla eşleşti. IP bloğunun devri veya kaynak verisinin güncellenmesi buna neden olabilir.",
    why: "Geçmiş ve güncel ağ kayıtları aynı IP için farklı sağlayıcı gösteriyor.",
    next: "Başka bir ağ kayıt kaynağıyla doğrulayın. Beklenmeyen bir değişiklikse sağlayıcıdan açıklama isteyin."
  },
  IP_ROTATION_SAME_NETWORK: {
    title: "Sitenin IP adresleri değişmiş, ağ sağlayıcısı aynı kalmış",
    meaning: "Önceki taramadan farklı IP adresleri görülüyor ancak aynı ağ sağlayıcısı kullanılmaya devam ediyor. Bu, yük dağıtımı ve CDN sistemlerinde normaldir.",
    why: "IP adresleri değişti fakat ağ sağlayıcısı kayıtları aynı kaldı.",
    next: "Genellikle işlem gerekmez. Bu değişim tek başına risk göstergesi değildir."
  },
  IP_COUNT_CHANGE_LARGE: {
    title: "Sitenin IP adresi sayısı belirgin biçimde değişmiş",
    meaning: "Bugünkü taramada bulunan IP adresi sayısı önceki taramadan belirgin biçimde farklı. Trafik artışı, yük dengeleme veya bölgesel sunucular bu duruma neden olabilir.",
    why: "Bugünkü ve önceki IP adresi sayıları arasındaki fark belirlenen eşiği aştı.",
    next: "Değişiklik beklenmiyorsa DNS sağlayıcısıyla doğrulayın. Tek başına kötü niyet göstergesi değildir."
  },
  IP_FAMILY_CHANGED: {
    title: "IPv4 veya IPv6 desteği değişmiş",
    meaning: "Site önceki taramaya göre IPv4 veya IPv6 adresi sunma biçimini değiştirmiş. Bu, normal bir ağ yapılandırması değişikliği olabilir.",
    why: "Bugünkü adres türleri geçmiş taramadaki adres türleriyle aynı değil.",
    next: "Siteye erişimde sorun yoksa işlem gerekmeyebilir. Beklenmeyen bir değişiklikse DNS ayarlarını kontrol edin."
  },
  TTL_SHARPLY_REDUCED: {
    title: "IP adresi bilgisinin saklama süresi belirgin biçimde kısalmış",
    meaning: "DNS kayıtlarının önbellekte tutulma süresi önceki taramaya göre düşmüş. Bu, planlı sunucu taşıma veya trafik dağıtımı hazırlığı olabilir.",
    why: "Bugünkü DNS saklama süresi, önceki taramadaki değerden belirgin biçimde düşük.",
    next: "Planlı bir değişiklik değilse DNS ayarlarını kontrol edin. Tek başına tehlike göstergesi değildir."
  },
  NON_GLOBAL_IP_NEWLY_APPEARED: {
    title: "Yeni taramada özel ağ adresi görülmüş",
    meaning: "Önceki taramada genel internet adresleri görülürken bu taramada internette doğrudan yönlendirilemeyen bir IP adresi de döndü.",
    why: "Yeni DNS yanıtı, önceki analizde bulunmayan özel veya yönlendirilemeyen bir adres içeriyor.",
    next: "Farklı bir DNS hizmetiyle tekrar kontrol edin. Beklenmeyen bir sonuçsa alan adının DNS ayarlarını inceleyin."
  },
  FAST_FLUX_LIKE_PATTERN: {
    title: "IP adresleri sık değişiyor; özel olarak incelenmeli",
    meaning: "Birden fazla taramada çok sayıda farklı IP ve ağ sağlayıcısı görüldü. Bu örüntü bazı kötüye kullanım yöntemlerine benzeyebilir; ancak CDN ve büyük trafik dağıtım sistemleri de benzer sonuçlar üretebilir.",
    why: "IP adresleri kısa aralıklarla değişti ve her taramada aynı adresler görülmedi. Sistem bu değişim örüntüsünü işaretledi.",
    next: "Bu bulguyu tek başına kesin tehdit saymayın. Başka DNS ve ağ kayıt kaynaklarıyla doğrulayın; değişimin site sahibince planlanıp planlanmadığını kontrol edin."
  }
};

function explainFinding(finding: Finding): FindingGuide {
  const known = findingGuides[finding.code];
  if (known) return known;
  if (finding.category === "data_quality") {
    return {
      title: finding.title,
      meaning: "Bu kontrol için gereken bilgilerin bir bölümü alınamadı veya doğrulanamadı. Eksik bilgi tek başına sitenin zararlı olduğu anlamına gelmez.",
      why: "Analiz sırasında bazı kayıtlar eksik, erişilemez veya tutarsız bulundu.",
      next: "Sonucu temkinli değerlendirin ve mümkünse daha sonra yeniden analiz edin."
    };
  }
  if (finding.category === "anomaly") {
    return {
      title: finding.title,
      meaning: "Bu alan adının önceki analizine göre bir değişiklik görüldü. Değişiklikler hosting veya DNS güncellemeleri gibi normal nedenlerle de oluşabilir.",
      why: "Bugünkü kayıtlar daha önce kaydedilmiş altyapı bilgileriyle karşılaştırıldı.",
      next: "Değişiklik beklenmiyorsa alan adı sahibi veya DNS sağlayıcısıyla doğrulayın. Tek başına saldırı kanıtı değildir."
    };
  }
  if (finding.category === "indicator") {
    return {
      title: finding.title,
      meaning: "Bu kontrol alışılmadık bir teknik işaret buldu. Bu, daha yakından bakılması gerektiğini gösterir; sitenin kesin olarak zararlı olduğunu kanıtlamaz.",
      why: "Bir IP veya ağ kaydı beklenen teknik koşullarla eşleşmedi.",
      next: "Teknik ayrıntıları ve diğer bulguları birlikte inceleyin; mümkünse farklı bir kaynaktan doğrulayın."
    };
  }
  return {
    title: finding.title,
    meaning: "Bu bulgu sitenin internet altyapısının nasıl çalıştığını anlatan bilgilendirici bir özelliktir. Tek başına güvenlik sorunu anlamına gelmez.",
    why: "DNS ve ağ kayıtlarından elde edilen teknik bilgiler değerlendirildi.",
    next: "Şu an için işlem gerekmiyor. Beklenmeyen bir değişiklik olduğunda geçmiş analizlerle karşılaştırın."
  };
}

const severityLabel = (value: string) => ({
  info: "Bilgi",
  low: "Kontrol edilmeli",
  medium: "Dikkat",
  high: "Önemli",
  critical: "Kritik"
}[value] || label(value));

const categoryLabel = (value?: string | null) => ({
  data_quality: "Veri yeterliliği",
  characteristic: "Altyapı bilgisi",
  indicator: "Kontrol işareti",
  anomaly: "Geçmişe göre değişim"
}[value || ""] || "Genel bulgu");

const sourceLabel = (value?: string | null) => ({
  dns: "DNS kayıtları",
  team_cymru_dns: "İnternet ağı kayıtları",
  analysis_history: "Önceki analizler"
}[value || ""] || label(value));

const sourceExplanation = (value?: string | null) => ({
  dns: "Alan adının hangi IP adreslerine yönlendirildiğini gösteren kayıtlar.",
  team_cymru_dns: "IP adreslerinin hangi internet ağı tarafından duyurulduğunu gösteren kayıtlar.",
  analysis_history: "Bu alan adının önceki taramalarında kaydedilmiş bilgiler."
}[value || ""] || "Bu kayıt, bulguyu desteklemek için kullanılan veri kaynağıdır.");

function getAnalysisInterpretation(analysis: AnalysisView, findings: Finding[]) {
  if (analysis.status === "failed") {
    return {
      tone: "caution",
      title: "Analiz tamamlanamadı",
      message: analysis.error_message || "Analiz sırasında bir hata oluştu. Bu nedenle alan adı hakkında güvenilir bir risk değerlendirmesi yapılamadı.",
      next: "Bir süre sonra yeniden deneyin."
    };
  }
  if (analysis.risk.score == null || analysis.risk.assessment_status === "not_assessable") {
    return {
      tone: "caution",
      title: "Risk değerlendirmesi için yeterli veri yok",
      message: "Alan adının internet altyapısına ait değerlendirilebilir IP bilgisi alınamadı. Bu nedenle risk puanı üretilmedi. Puanın olmaması, sitenin güvenli olduğu anlamına gelmez.",
      next: "Alan adını ve bağlantınızı kontrol edip daha sonra tekrar deneyin."
    };
  }
  if (analysis.risk.assessment_status === "partial") {
    return {
      tone: "caution",
      title: "Değerlendirme kısmen tamamlandı",
      message: "Bazı altyapı bilgileri alındı ancak ağ kayıtlarının bir bölümü doğrulanamadı. Görünen risk puanı yalnızca elde edilebilen verilere dayanıyor.",
      next: "Sonucu kesin kabul etmeyin. Eksik kayıtlar tamamlandığında yeniden analiz edin."
    };
  }
  if (analysis.risk.score === 0) {
    const infoCount = findings.filter((item) => item.severity === "info").length;
    return {
      tone: "good",
      title: "Bu taramada risk puanı oluşturan bir işaret bulunmadı",
      message: infoCount
        ? `${findings.length} bulgu görüntüleniyor; bunların ${infoCount} tanesi bilgilendirme amaçlı. Mevcut kontrollerde risk puanını artıran bir gösterge tespit edilmedi.`
        : "Mevcut kontrollerde risk puanını artıran bir gösterge tespit edilmedi.",
      next: "Bu olumlu bir sonuçtur; ancak tek bir altyapı taraması sitenin kesinlikle güvenli olduğunu garanti etmez."
    };
  }
  const level = analysis.risk.level;
  const messages: Record<string, { title: string; message: string }> = {
    low: {
      title: "Az sayıda kontrol işareti bulundu",
      message: "Bazı bulgular risk puanına katkı yaptı. Bunlar tek başına sitenin zararlı olduğunu kanıtlamaz; ayrıntılarını inceleyin."
    },
    medium: {
      title: "Dikkat gerektiren bulgular var",
      message: "Birden fazla veya daha belirgin teknik işaret risk puanına yansıdı. Bulguları ve dayanak kayıtları birlikte inceleyin."
    },
    high: {
      title: "Önemli risk işaretleri bulundu",
      message: "Analiz, dikkate alınması gereken birden fazla güçlü işaret tespit etti. Siteyle hassas bilgi paylaşmadan önce bulguları doğrulayın."
    },
    critical: {
      title: "Ciddi risk işaretleri bulundu",
      message: "Analiz sonucu yüksek öncelikli göstergeler içeriyor. Bu sonuç tek başına kesin hüküm değildir ancak dikkatli davranmanız gerekir."
    }
  };
  const selected = messages[level || "low"] || messages.low;
  return {
    tone: "caution",
    title: selected.title,
    message: selected.message,
    next: "Her bulgunun neden göründüğünü ve hangi kayda dayandığını aşağıda inceleyin."
  };
}

function confidenceExplanation(score?: number | null) {
  if (score == null) return "Sonucun güvenilirliği hesaplanamadı; yeterli veri bulunmuyor.";
  if (score >= 80) return "Veri kapsamı ve kayıt tutarlılığı iyi. Bu puan sitenin güvenli olma olasılığı değildir; analizde kullanılan verilerin kalitesini anlatır.";
  if (score >= 60) return "Bazı kontroller tamamlandı ancak eksik veya doğrulanamayan bilgiler var. Sonucu temkinli değerlendirin.";
  return "Çok sayıda bilgi eksik veya tutarsız. Bu sonuçla kesin karar vermeyin; daha sonra tekrar analiz edin.";
}

export default function App() {
  const [domain, setDomain] = useState("");
  const [analysis, setAnalysis] = useState<AnalysisView | null>(null);
  const [history, setHistory] = useState<AnalysisView[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [evidence, setEvidence] = useState<EvidenceResponse | null>(null);
  const [network, setNetwork] = useState<NetworkIp[]>([]);
  const [tab, setTab] = useState<Tab>("overview");
  const [health, setHealth] = useState<"checking" | "online" | "offline">("checking");
  const [dbHealth, setDbHealth] = useState<"checking" | "online" | "offline" | "unconfigured" | "auth-error">("checking");
  const [dbMessage, setDbMessage] = useState("");
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const refreshHistory = useCallback(async (): Promise<AnalysisView[] | null> => {
    setHistoryLoading(true);
    try {
      const items = await getAnalyses(10);
      setHistory(items);
      setHistoryError("");
      return items;
    } catch (e) {
      setHistory([]);
      setHistoryError(e instanceof Error ? e.message : "Analiz geçmişi yüklenemedi.");
      return null;
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  const loadDetails = useCallback(async (id: string) => {
    const [nextFindings, nextEvidence, nextNetwork] = await Promise.all([
      getFindings(id), getEvidence(id), getNetwork(id),
    ]);
    setFindings(nextFindings);
    setEvidence(nextEvidence);
    setNetwork(nextNetwork);
  }, []);

  const selectAnalysis = useCallback(async (item: AnalysisView) => {
    setError(""); setNotice("");
    try {
      const full = await getAnalysis(item.id);
      setAnalysis(full);
      if (!activeStatuses.has(full.status)) await loadDetails(full.id);
      else { setFindings([]); setEvidence(null); setNetwork([]); }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Analiz detayları yüklenemedi.");
    }
  }, [loadDetails]);

  useEffect(() => {
    let cancelled = false;
    getHealth().then(() => { if (!cancelled) setHealth("online"); }).catch(() => { if (!cancelled) setHealth("offline"); });
    getDatabaseHealth().then(() => {
      if (!cancelled) { setDbHealth("online"); setDbMessage(""); }
    }).catch((e: Error) => {
      if (cancelled) return;
      const message = e.message || "Veritabanı durumu alınamadı.";
      const lower = message.toLowerCase();
      setDbMessage(message);
      if (lower.includes("api-key") || lower.includes("api anahtar") || lower.includes("geçersiz")) {
        setDbHealth("auth-error");
      } else if (lower.includes("not configured") || lower.includes("yapılandır") || lower.includes("tanımlı olmalı")) {
        setDbHealth("unconfigured");
      } else {
        setDbHealth("offline");
      }
    });

    const loadLatest = async () => {
      const items = await refreshHistory();
      if (cancelled || !items?.length) return;
      const latest = items[0];
      setAnalysis(latest);
      if (!activeStatuses.has(latest.status)) {
        try {
          const full = await getAnalysis(latest.id);
          if (cancelled) return;
          setAnalysis(full);
          await loadDetails(full.id);
        } catch (e) {
          if (!cancelled) setError(e instanceof Error ? e.message : "Son analiz yüklenemedi.");
        }
      }
    };
    void loadLatest();
    return () => { cancelled = true; };
  }, [loadDetails, refreshHistory]);

  useEffect(() => {
    if (!analysis || !activeStatuses.has(analysis.status)) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const updated = await getAnalysis(analysis.id);
        if (cancelled) return;
        setAnalysis(updated);
        if (!activeStatuses.has(updated.status)) {
          try { await loadDetails(updated.id); } catch (e) { setError(e instanceof Error ? e.message : "Sonuçlar yüklenemedi."); }
          await refreshHistory();
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Analiz durumu alınamadı.");
      }
    };
    const timer = window.setInterval(() => void poll(), 2500);
    void poll();
    return () => { cancelled = true; window.clearInterval(timer); };
  }, [analysis?.id, analysis?.status, loadDetails, refreshHistory]);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!domain.trim()) return;
    setBusy(true); setError(""); setNotice(""); setTab("overview");
    try {
      const accepted = await startAnalysis(domain.trim());
      setNotice(accepted.reused ? "Aynı domain için devam eden analiz bulundu; mevcut sonuç izleniyor." : "Analiz kuyruğa alındı. Sonuçlar otomatik güncellenecek.");
      const current = await getAnalysis(accepted.analysis_id);
      setAnalysis(current); setFindings([]); setEvidence(null); setNetwork([]);
      await refreshHistory();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Analiz başlatılamadı.");
    } finally { setBusy(false); }
  };

  const riskTone = useMemo(() => {
    const score = analysis?.risk.score;
    if (score == null) return "neutral";
    return score >= 75 ? "danger" : score >= 45 ? "warning" : "good";
  }, [analysis?.risk.score]);

  const statusText = (status: string) => ({ pending: "Bekliyor", running: "Çalışıyor", completed: "Tamamlandı", failed: "Başarısız" }[status] || status);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark">IT</div><div><strong>Internet Trust</strong><span>INTELLIGENCE PLATFORM</span></div></div>
        <div className="side-label">MODÜLLER</div>
        <button className="side-link selected"><span className="side-icon">◈</span> Altyapı Analizi <span className="side-dot" /></button>
        <div className="side-note"><span className="pulse" /> Geliştirme ortamı</div>
        <div className="sidebar-bottom"><div className="side-label">SİSTEM DURUMU</div><StatusLine title="Backend API" status={health} /><StatusLine title="Supabase veritabanı" status={dbHealth} detail={dbMessage} /></div>
      </aside>

      <main className="main-content">
        <header className="topbar"><div><div className="eyebrow">GÜVENLİK ANALİZİ / MODÜL 02</div><h1>İnternet Altyapısı Analizi</h1><p>Bir alan adının internet altyapısını inceleyin; sonuçların ne anlama geldiğini ve hangi noktaların dikkat gerektirdiğini görün.</p></div><div className="top-status"><span className="live-dot" /> YEREL ÇALIŞMA ORTAMI</div></header>

        <section className="search-panel">
          <div className="panel-heading"><div><span className="eyebrow">YENİ ANALİZ</span><h2>Bir domain ile başlayın</h2></div><span className="step-tag">01 / INPUT</span></div>
          <form className="search-form" onSubmit={onSubmit}>
            <label className="domain-field"><span>ALAN ADI</span><input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" autoComplete="off" spellCheck={false} /></label>
            <button className="primary-button" type="submit" disabled={busy || !domain.trim()}>{busy ? <><span className="button-spinner" /> Başlatılıyor</> : <>Analizi başlat <span>↗</span></>}</button>
          </form>
          <div className="form-hint">Yalnızca domain girin. Örnek: <button type="button" onClick={() => setDomain("github.com")}>github.com</button></div>
        </section>

        {error && <div className="alert error"><strong>İşlem tamamlanamadı</strong><span>{error}</span><button onClick={() => setError("")} aria-label="Kapat">×</button></div>}
        {notice && <div className="alert info"><span>{notice}</span><button onClick={() => setNotice("")} aria-label="Kapat">×</button></div>}

        <div className="content-grid">
          <section className="results-column">
            <div className="section-heading"><div><span className="eyebrow">ANALYSIS WORKSPACE</span><h2>Analiz sonucu</h2></div>{analysis && <span className={`status-pill ${analysis.status}`}>{statusText(analysis.status)}</span>}</div>
            {!analysis ? <div className="empty-state"><div className="empty-icon">⌁</div><h3>Henüz bir analiz seçilmedi</h3><p>Yukarıdaki alana bir domain yazıp analizi başlatın. Sonuçlar burada görüntülenecek.</p><div className="empty-steps"><span>01 <b>Domain gir</b></span><i /> <span>02 <b>Analizi bekle</b></span><i /> <span>03 <b>Kanıtları incele</b></span></div></div> : <>
              <div className="entity-card"><div className="entity-symbol">◎</div><div className="entity-info"><span>ANALİZ EDİLEN DOMAIN</span><strong>{analysis.domain}</strong><small>ID: {analysis.id}</small></div><div className="entity-date"><span>OLUŞTURULMA</span><strong>{formatDate(analysis.created_at)}</strong></div></div>
              {activeStatuses.has(analysis.status) ? <div className="progress-card"><div className="progress-head"><div><span className="eyebrow">ANALİZ MOTORU</span><h3>Altyapı verileri toplanıyor</h3></div><span className="working-indicator"><span className="pulse" /> LIVE</span></div><div className="progress-track"><span /></div><p>DNS ve ASN kaynakları inceleniyor. Bu alan otomatik olarak güncellenecek.</p></div> : <>
                {(() => {
                  const interpretation = getAnalysisInterpretation(analysis, findings);
                  const infoCount = findings.filter((item) => item.severity === "info").length;
                  const reviewCount = findings.length - infoCount;
                  return <section className={`interpretation-card ${interpretation.tone}`} aria-live="polite">
                    <div className="interpretation-top"><span className="eyebrow">KISA SONUÇ</span><span className={`interpretation-badge ${interpretation.tone}`}>{interpretation.tone === "good" ? "Olumlu sonuç" : "İnceleme gerekli"}</span></div>
                    <h3>{interpretation.title}</h3>
                    <p>{interpretation.message}</p>
                    <div className="interpretation-next"><strong>Ne yapmalısınız?</strong><span>{interpretation.next}</span></div>
                    <div className="score-meaning-grid">
                      <div><strong>Risk puanı nedir?</strong><span>Sitenin altyapısında bulunan risk işaretlerini özetler. 0 puan, bu taramada risk puanına katkı yapan işaret bulunmadığını gösterir; kesin güvenlik garantisi değildir.</span></div>
                      <div><strong>Güvenilirlik puanı nedir?</strong><span>Toplanan verilerin kapsamını ve tutarlılığını anlatır. Sitenin güvenli olma ihtimali veya doğruluk yüzdesi değildir.</span></div>
                    </div>
                    <div className="interpretation-foot">{infoCount} bilgilendirme · {reviewCount} dikkat gerektiren bulgu</div>
                  </section>;
                })()}
                <div className="metric-grid">
                  <Metric title="RİSK PUANI" value={scoreText(analysis.risk.score)} detail={analysis.risk.score == null ? "Hesaplanamadı" : `${label(analysis.risk.level)} risk düzeyi`} tone={riskTone} icon="◉" />
                  <Metric title="SONUÇ GÜVENİLİRLİĞİ" value={scoreText(analysis.confidence.score)} detail={`${label(analysis.confidence.level)} güvenilirlik`} tone="blue" icon="⌖" />
                  <Metric title="BULGU SAYISI" value={String(findings.length)} detail={`${infoCountLabel(findings)}`} tone="purple" icon="◇" />
                </div>
                <div className="tabs">{([ ["overview", "Genel Bakış"], ["findings", `Bulgular (${findings.length})`], ["evidence", `Kanıtlar (${evidence?.items.length ?? 0})`], ["network", `Ağ bilgileri (${network.length})`] ] as [Tab, string][]).map(([key, title]) => <button key={key} className={tab === key ? "active" : ""} onClick={() => setTab(key)}>{title}</button>)}</div>
                <div className="tab-content">
                  {tab === "overview" && <>
                    <div className="summary-card">
                      <div className="card-title">BU SONUÇ NASIL OKUNMALI?</div>
                      <p>Risk puanı ve sonuç güvenilirliği farklı şeyleri ölçer. Risk puanı bulunan işaretleri, güvenilirlik puanı ise bu değerlendirmede kullanılan verilerin ne kadar yeterli ve tutarlı olduğunu gösterir.</p>
                      <div className="score-row"><span>Risk değerlendirmesi</span><b>{analysis.risk.assessment_status === "assessed" ? "Tamamlandı" : analysis.risk.assessment_status === "partial" ? "Kısmen tamamlandı" : "Yapılamadı"}</b></div>
                      <div className="score-row"><span>Bilgilendirme amaçlı bulgular</span><b>{findings.filter((item) => item.severity === "info").length}</b></div>
                      <div className="score-row"><span>Dikkat gerektiren bulgular</span><b>{findings.filter((item) => item.severity !== "info").length}</b></div>
                      <div className="score-row"><span>Karşılaştırılabilir geçmiş tarama</span><b>{findings.some((item) => item.code === "NO_BASELINE") ? "Henüz yok" : "Var"}</b></div>
                      <div className="summary-meta"><span>Tamamlanma: {formatDate(analysis.completed_at)}</span><span>Analiz kimliği: {analysis.id}</span></div>
                    </div>
                    <div className="summary-card confidence-explainer">
                      <div className="card-title">SONUÇ GÜVENİLİRLİĞİ NE ANLAMA GELİR?</div>
                      <p>{confidenceExplanation(analysis.confidence.score)}</p>
                    </div>
                    <details className="glossary">
                      <summary>Teknik terimleri sade dille öğrenin</summary>
                      <div className="glossary-grid">
                        <div><strong>DNS</strong><span>Alan adını, bilgisayarların bağlanabileceği IP adresine çeviren internet rehberi.</span></div>
                        <div><strong>IP adresi</strong><span>İnternete bağlı bir sunucu veya hizmetin ağ üzerindeki adresi.</span></div>
                        <div><strong>ASN</strong><span>Bir internet ağını işleten kurum veya sağlayıcının ağ kimliği.</span></div>
                        <div><strong>IPv4 / IPv6</strong><span>İnternette kullanılan iki farklı IP adresleme biçimi.</span></div>
                        <div><strong>DNS saklama süresi (TTL)</strong><span>Bir adres bilgisinin yenilenmeden önce ne kadar süre önbellekte tutulacağı.</span></div>
                        <div><strong>Önceki analiz kaydı</strong><span>Bugünkü sonuçları geçmiş taramalarla karşılaştırmak için saklanan kayıt.</span></div>
                        <div><strong>CDN</strong><span>İçeriği farklı noktalardan sunarak sitelerin hızlanmasına ve trafiğin dağılmasına yardımcı olan ağ hizmeti.</span></div>
                        <div><strong>BGP ağ kaydı</strong><span>İnternette hangi IP adres aralıklarının hangi ağlar tarafından duyurulduğunu gösteren yönlendirme bilgisi.</span></div>
                      </div>
                    </details>
                  </>}
                  {tab === "findings" && <>
                    <div className="tab-intro"><strong>Bulgular ne demek?</strong><span>Her bulgu, yapılan kontrollerde görülen bir durumu anlatır. “Bilgi” etiketi risk bulunduğu anlamına gelmez. Her kartta ne anlama geldiğini ve ne yapabileceğinizi bulabilirsiniz.</span></div>
                    <div className="list-card">{findings.length ? findings.map((f) => {
                      const guide = explainFinding(f);
                      return <article className={`finding ${f.severity === "info" ? "finding-info" : "finding-review"}`} key={f.id}>
                        <div className="finding-top"><span className={`severity ${f.severity}`}>{severityLabel(f.severity)}</span><span className="finding-category">{categoryLabel(f.category)}</span><code>{f.code}</code></div>
                        <h3>{guide.title}</h3>
                        <p className="finding-meaning">{guide.meaning}</p>
                        <div className="finding-explain-grid">
                          <div><strong>Neden bu sonucu gördüm?</strong><span>{guide.why}</span></div>
                          <div><strong>Ne yapmalıyım?</strong><span>{guide.next}</span></div>
                        </div>
                        <details className="technical-detail">
                          <summary>Teknik ayrıntıyı göster</summary>
                          <p>{f.rationale}</p>
                          {f.affected.length > 0 && <div className="technical-values"><strong>İlgili kayıtlar:</strong> {f.affected.join(", ")}</div>}
                          <div className="technical-values"><strong>Bulgu kodu:</strong> <code>{f.code}</code> · <strong>Kategori:</strong> {categoryLabel(f.category)}</div>
                        </details>
                      </article>;
                    }) : <EmptyMessage text="Bu analiz için bulgu kaydı bulunamadı." />}</div>
                  </>}
                  {tab === "evidence" && <>
                    <div className="tab-intro"><strong>Kanıtlar neden gösteriliyor?</strong><span>Bu kayıtlar, bulguların hangi gerçek DNS, IP ve ağ bilgilerine dayandığını gösterir. Teknik ifadeleri görmek zorunda değilsiniz; ham kayıtlar her kanıtın altında açılabilir.</span></div>
                    <div className="list-card">{evidence?.source_summary?.length ? <div className="source-summary">{evidence.source_summary.map((s) => <div key={s.source_code}><b>{s.evidence_count}</b><span>{sourceLabel(s.source_code)}</span><small>{s.entity_count} kayıt · {sourceExplanation(s.source_code)}</small></div>)}</div> : null}{evidence?.items.length ? evidence.items.map((item) => <article className="evidence-item" key={item.id}><div className="finding-top"><span className={`severity ${item.severity}`}>{severityLabel(item.severity)}</span><code>{item.finding_code || "EVIDENCE"}</code></div><h3>{sourceLabel(item.source)}</h3><p className="evidence-meaning">{sourceExplanation(item.source)}</p><p className="evidence-description">{item.description}</p><div className="finding-foot"><span>İlgili kayıt: {item.entity}</span><span>{formatDate(item.observed_at)}</span></div><details className="technical-detail"><summary>Ham kanıt kaydını göster</summary><pre>{JSON.stringify(item.raw || {}, null, 2)}</pre></details></article>) : <EmptyMessage text="Bu analiz için kanıt kaydı bulunamadı." />}</div>
                  </>}
                  {tab === "network" && <>
                    <div className="tab-intro"><strong>Ağ bilgileri nasıl okunur?</strong><span>Bu bölüm teknik kayıtları gösterir. IP adresi sunucunun internet adresidir. ASN, bu adresin bağlı olduğu ağ işletmecisinin kimliğidir. “Kayıt ülkesi” sunucunun fiziksel konumunu göstermez.</span></div>
                    <div className="table-wrap"><table><thead><tr><th>IP ADRESİ</th><th>KAYIT TÜRÜ</th><th>DNS SAKLAMA (SN)</th><th>AĞ KİMLİĞİ (ASN)</th><th>AĞ İŞLETMECİSİ</th><th>KAYIT ÜLKESİ</th></tr></thead><tbody>{network.map((n) => <tr key={`${n.ip}-${n.record_type}`}><td className="mono">{n.ip}</td><td>{n.record_type === "A" ? "IPv4" : n.record_type === "AAAA" ? "IPv6" : n.record_type}</td><td>{n.ttl ?? "—"}</td><td className="mono">{n.asn?.asn ?? "—"}</td><td>{n.asn?.org_name || n.asn?.as_name || "—"}</td><td>{n.asn?.registry_country_code || "—"}</td></tr>)}</tbody></table>{!network.length && <EmptyMessage text="Ağ kaydı bulunamadı." />}</div>
                  </>}
                </div>
              </>}
            </>}
          </section>

          <aside className="history-column"><div className="history-heading"><div><span className="eyebrow">GEÇMİŞ</span><h2>Son analizler</h2></div><button onClick={() => void refreshHistory()} title="Yenile" aria-label="Analiz geçmişini yenile">↻</button></div>{historyLoading ? <div className="history-empty">Analiz geçmişi yükleniyor…</div> : history.length ? <div className="history-list">{history.map((item) => <button className={`history-item ${analysis?.id === item.id ? "current" : ""}`} key={item.id} onClick={() => void selectAnalysis(item)} aria-pressed={analysis?.id === item.id}><span className="history-status" data-status={item.status} /><span className="history-info"><strong>{item.domain}</strong><small>{formatDate(item.created_at)}</small></span><span className="history-score">{item.risk.score == null ? "—" : Math.round(item.risk.score)}</span></button>)}</div> : historyError ? <div className="history-error"><strong>Geçmiş yüklenemedi</strong><span>{historyError}</span><small>frontend/.env.local içindeki ITI_API_KEY değerini backend/.env dosyasındaki API_KEY ile karşılaştırın ve Vite sunucusunu yeniden başlatın.</small></div> : <div className="history-empty">Henüz kayıtlı analiz yok.</div>}<div className="history-foot">Son 10 analiz gösteriliyor.</div></aside>
        </div>
        <footer><span>INTERNET TRUST INTELLIGENCE</span><span>INFRASTRUCTURE ANALYSIS · LOCAL DEVELOPMENT</span></footer>
      </main>
    </div>
  );
}

function StatusLine({ title, status, detail }: { title: string; status: string; detail?: string }) {
  const text = status === "online" ? "Bağlı" : status === "checking" ? "Kontrol ediliyor" : status === "unconfigured" ? "Yapılandırılmadı" : status === "auth-error" ? "API anahtarı gerekli" : "Bağlantı yok";
  return <div className="status-line" title={detail || text}><span className={`status-light ${status}`} /><span>{title}</span><small>{text}</small></div>;
}
function infoCountLabel(items: Finding[]) {
  const info = items.filter((item) => item.severity === "info").length;
  const review = items.length - info;
  return `${info} bilgi · ${review} inceleme`;
}
function Metric({ title, value, detail, tone, icon }: { title: string; value: string; detail: string; tone: string; icon: string }) {
  return <div className={`metric-card ${tone}`}><div className="metric-top"><span>{title}</span><i>{icon}</i></div><strong>{value}</strong><small>{detail}</small></div>;
}
function EmptyMessage({ text }: { text: string }) { return <div className="inline-empty">{text}</div>; }
