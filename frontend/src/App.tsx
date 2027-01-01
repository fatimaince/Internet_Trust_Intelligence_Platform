import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AnalysisView, EvidenceResponse, Finding, NetworkIp, getAnalyses, getAnalysis,
  getDatabaseHealth, getEvidence, getFindings, getHealth, getNetwork, startAssessment,
  getAssessmentHistory, getAssessmentDetail,
} from "./services/api";
import type { AssessmentDetail, AssessmentSummary } from "./types/integration";
import ReputationWorkspace from "./modules/reputation";
import BehaviorWorkspace from "./modules/behavior";
import InfrastructureWorkspace from "./modules/infrastructure";
import DomainWorkspace from "./modules/domain";
import "./styles.css";

type Tab = "overview" | "infrastructure" | "findings" | "evidence" | "behavior" | "domain" | "reputation";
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
  const meaning = "Bu puan sitenin güvenli olma olasılığı veya analiz sonuçlarının doğruluk yüzdesi değildir; analizde kullanılan verilerin kapsamını ve tutarlılığını anlatır.";
  if (score == null) return "Sonucun güvenilirliği hesaplanamadı; yeterli veri bulunmuyor. " + meaning;
  if (score >= 80) return "Veri kapsamı ve kayıt tutarlılığı iyi. " + meaning;
  if (score >= 60) return "Bazı kontroller tamamlandı ancak eksik veya doğrulanamayan bilgiler var. Sonucu temkinli değerlendirin. " + meaning;
  return "Çok sayıda bilgi eksik veya tutarsız. Bu sonuçla kesin karar vermeyin; daha sonra tekrar analiz edin. " + meaning;
}

export default function App() {
  const [domain, setDomain] = useState("");
  const [analysis, setAnalysis] = useState<AnalysisView | null>(null);
  const [history, setHistory] = useState<AnalysisView[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [evidence, setEvidence] = useState<EvidenceResponse | null>(null);
  const [network, setNetwork] = useState<NetworkIp[]>([]);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!menuOpen) return;
    const dismiss = (event: Event) => {
      const target = event.target as Node;
      if (!menu.current?.contains(target) && !menuButton.current?.contains(target)) setMenuOpen(false);
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMenuOpen(false);
        menuButton.current?.focus();
      }
    };
    const close = () => setMenuOpen(false);
    const desktop = window.matchMedia?.("(min-width: 821px)");
    desktop?.addEventListener("change", close);
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("focusin", dismiss);
    document.addEventListener("keydown", escape);
    return () => {
      desktop?.removeEventListener("change", close);
      document.removeEventListener("pointerdown", dismiss);
      document.removeEventListener("focusin", dismiss);
      document.removeEventListener("keydown", escape);
    };
  }, [menuOpen]);

  const [tab, setTab] = useState<Tab>("overview");
  const [health, setHealth] = useState<"checking" | "online" | "offline">("checking");
  const [dbHealth, setDbHealth] = useState<"checking" | "online" | "offline" | "unconfigured" | "auth-error">("checking");
  const [dbMessage, setDbMessage] = useState("");
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [busy, setBusy] = useState(false);
  const [assessment, setAssessment] = useState<AssessmentDetail | null>(null);
  const [assessmentHistory, setAssessmentHistory] = useState<AssessmentSummary[]>([]);
  const [assessmentHistoryLoading, setAssessmentHistoryLoading] = useState(true);
  const [assessmentHistoryError, setAssessmentHistoryError] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
const refreshAssessmentHistory = useCallback(async () => {
  setAssessmentHistoryLoading(true);
  setAssessmentHistoryError("");

  try {
    const items = await getAssessmentHistory(10);
    setAssessmentHistory(items);
  } catch (e) {
    setAssessmentHistoryError(
      e instanceof Error ? e.message : "Ortak geçmiş yüklenemedi."
    );
  } finally {
    setAssessmentHistoryLoading(false);
  }
}, []);

useEffect(() => {
  void refreshAssessmentHistory();
}, [refreshAssessmentHistory]);

const selectAssessment = async (item: AssessmentSummary) => {
  if (busy) return;

  setBusy(true);
  setError("");
  setNotice("");

  try {
    const detail = await getAssessmentDetail(item.assessment_id);
    setAssessment(detail);
    setDomain(detail.display_target);
    setTab("overview");
    setNotice("Kayıtlı değerlendirme açıldı.");
  } catch (e) {
    setError(
      e instanceof Error ? e.message : "Değerlendirme açılamadı."
    );
  } finally {
    setBusy(false);
  }
};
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
    setError("");
    setNotice("");
    setAssessment(null);
    try {
      const full = await getAnalysis(item.id);
      setAnalysis(full);
      setTab("overview");
      if (!activeStatuses.has(full.status)) await loadDetails(full.id);
      else {
        setFindings([]);
        setEvidence(null);
        setNetwork([]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Analiz detayları yüklenemedi.");
    }
  }, [loadDetails]);

  useEffect(() => {
    let cancelled = false;
    getHealth()
      .then(() => { if (!cancelled) setHealth("online"); })
      .catch(() => { if (!cancelled) setHealth("offline"); });
    getDatabaseHealth()
      .then(() => {
        if (!cancelled) {
          setDbHealth("online");
          setDbMessage("");
        }
      })
      .catch((e: Error) => {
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
          try {
            await loadDetails(updated.id);
          } catch (e) {
            setError(e instanceof Error ? e.message : "Sonuçlar yüklenemedi.");
          }
          await refreshHistory();
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Analiz durumu alınamadı.");
      }
    };
    const timer = window.setInterval(() => void poll(), 2500);
    void poll();
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [analysis?.id, analysis?.status, loadDetails, refreshHistory]);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const candidate = domain.trim();
    if (!candidate) return;
    setBusy(true);
    setError("");
    setNotice("");
    setTab("overview");
    try {
      setAssessment(null);
      const detail = await startAssessment(candidate);
      setAssessment(detail);
      setNotice("Ortak değerlendirme tamamlandı; modül durumlarını aşağıda inceleyin.");
      await refreshHistory();
      await refreshAssessmentHistory();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Analiz başlatılamadı.");
    } finally {
      setBusy(false);
    }
  };

  const statusText = (status: string) => ({
    pending: "Sırada",
    running: "Analiz ediliyor",
    completed: "Tamamlandı",
    partial: "Kısmi sonuç",
    skipped: "Atlandı",
    timed_out: "Zaman aşımı",
    failed: "Tamamlanamadı",
  }[status] || status);

  const interpretation = analysis ? getAnalysisInterpretation(analysis, findings) : null;
  const riskScore = analysis?.risk.score ?? null;
  const confidenceScore = analysis?.confidence.score ?? null;
  const riskTone = riskScore == null ? "neutral" : riskScore >= 75 ? "danger" : riskScore >= 45 ? "warning" : "good";
  const infoCount = findings.filter((item) => item.severity === "info").length;
  const reviewCount = findings.length - infoCount;
  const uniqueAsns = new Set(network.map((item) => item.asn?.asn).filter((value): value is number => typeof value === "number"));
  const provider = network.find((item) => item.asn?.org_name || item.asn?.as_name);
  const registryCountry = network.find((item) => item.asn?.registry_country_code)?.asn?.registry_country_code;
  const domainHistory = useMemo(
    () => analysis
      ? history.filter((item) => item.domain.toLowerCase() === analysis.domain.toLowerCase() && item.risk.score != null).slice().reverse()
      : [],
    [history, analysis?.domain],
  );
  const trendPoints = domainHistory.map((item, index) => {
    const x = domainHistory.length < 2 ? 24 : 24 + (552 * index) / (domainHistory.length - 1);
    const y = 130 - ((item.risk.score ?? 0) / 100) * 104;
    return { x, y, score: item.risk.score ?? 0, date: item.created_at };
  });
  const trendPath = trendPoints.map((point) => point.x + "," + point.y).join(" ");

  const navigate = (destination: Tab) => {
    if (menuOpen) {
      setMenuOpen(false);
      menuButton.current?.focus();
    }
    setTab(destination);
    if (destination === "infrastructure") window.location.hash = "#/";
    if (destination === "overview") {
      setError("");
    }
  };

  if (tab === "infrastructure") return <InfrastructureWorkspace onExit={() => setTab("overview")} />;
  if (tab === "domain") return <DomainWorkspace onExit={() => setTab("overview")} />;

  return (
    <div className={"iti-shell" + (tab === "behavior" ? " behavior-active" : tab === "reputation" ? " rep-active" : "")}>
      <aside className="iti-sidebar">
        <a className="iti-brand" href="#top" aria-label="Internet Trust Intelligence ana sayfa">
          <span className="iti-brand-mark"><ShieldMark /></span>
          <span className="iti-brand-copy"><strong>INTERNET TRUST</strong><small>INTELLIGENCE PLATFORM</small></span>
        </a>

        <button type="button" className="iti-menu-toggle" ref={menuButton}
          aria-controls="iti-navigation" aria-expanded={menuOpen}
          aria-label={menuOpen ? "Menüyü kapat" : "Menüyü aç"}
          onClick={() => setMenuOpen(open => !open)}>
          <span aria-hidden="true">{menuOpen ? "×" : "☰"}</span> Menü
        </button>
        <div id="iti-navigation" ref={menu} className={"iti-navigation" + (menuOpen ? " is-open" : "")}>
          <div className="sidebar-section-label">WORKSPACE</div>
          <nav className="iti-nav" aria-label="Ana gezinme">
            <button aria-current={tab === "overview" ? "page" : undefined} className={tab === "overview" ? "active" : ""} onClick={() => navigate("overview")}><NavIcon type="grid" /> Dashboard</button>
            <button onClick={() => navigate("domain")}><NavIcon type="globe" /> Domain Analysis</button>
            <button aria-current={tab === "behavior" ? "page" : undefined} className={tab === "behavior" ? "active" : ""} onClick={() => navigate("behavior")}><NavIcon type="radar" /> Behavior Analysis</button>
            <button onClick={() => navigate("infrastructure")}><NavIcon type="network" /> IP / ASN Analysis</button>
            <button onClick={() => navigate("infrastructure")}><NavIcon type="layers" /> Infrastructure Analysis</button>
            <button aria-current={tab === "reputation" ? "page" : undefined} className={tab === "reputation" ? "active" : ""} onClick={() => navigate("reputation")}><NavIcon type="shield" /> Reputation Analysis</button>
            <button aria-current={tab === "evidence" ? "page" : undefined} className={tab === "evidence" ? "active" : ""} onClick={() => navigate("evidence")}><NavIcon type="file" /> Evidence</button>
            <button className="nav-soon" disabled title="Raporlama modülü henüz etkin değil"><NavIcon type="chart" /> Reports <small>SOON</small></button>
          </nav>

          <div className="sidebar-section-label secondary-label">SYSTEM</div>
          <nav className="iti-nav system-nav" aria-label="Sistem menüsü">
            <button className="nav-soon" disabled title="Ayarlar henüz etkin değil"><NavIcon type="settings" /> Settings <small>SOON</small></button>
          </nav>

        </div>
        <div className="sidebar-bottom">
          <div className="sidebar-section-label">CONNECTION STATUS</div>
          <StatusLine title="Backend API" status={health} />
          <StatusLine title="Supabase" status={dbHealth} detail={dbMessage} />
          <div className="sidebar-version"><span className="status-pulse" /> LOCAL ENVIRONMENT <span>ITI / 0.1</span></div>
        </div>
      </aside>

      <main className={"iti-main" + (tab === "behavior" ? " behavior-mode" : tab === "reputation" ? " rep-mode" : "")} id="top">
        <header className="topbar">
          <div className="breadcrumb"><span>INTELLIGENCE</span><i>/</i><strong>{tab === "behavior" ? "BEHAVIOR ANALYSIS" : tab === "reputation" ? "REPUTATION ANALYSIS" : "TRUST DASHBOARD"}</strong></div>
          <div className="topbar-right"><span className="topbar-secure"><span /> SECURE WORKSPACE</span><div className="user-orbit">IT</div></div>
        </header>

        {tab === "reputation" && <ReputationWorkspace initialTarget={domain.trim() || analysis?.domain} />}
        {tab === "behavior" && <BehaviorWorkspace initialTarget={assessment?.display_target || domain.trim() || analysis?.domain} initialAssessmentId={assessment?.assessment_id} />}
        <section className="hero-intelligence">
          <div className="hero-copy">
            <div className="hero-kicker"><span className="kicker-line" /> DIGITAL TRUST / MODULE 02</div>
            <h1>Trust <span>Intelligence</span></h1>
            <p className="hero-subtitle">Her dijital kimliğin arkasındaki altyapıyı, güven sinyallerini ve değişimleri keşfedin.</p>
            <form className="domain-search" onSubmit={onSubmit}>
              <div className="search-input-wrap">
                <span className="search-prefix"><NavIcon type="globe" /></span>
                <label>
                  <small>ANALİZ EDİLECEK ALAN ADI</small>
                  <input
                    value={domain}
                    onChange={(event) => setDomain(event.target.value)}
                    placeholder="example.com"
                    autoComplete="off"
                    spellCheck={false}
                    aria-label="Analiz edilecek alan adı"
                  />
                </label>
                {domain && <button className="clear-domain" type="button" onClick={() => setDomain("")} aria-label="Alan adını temizle">×</button>}
              </div>
              <button className="analyze-button" type="submit" disabled={busy || !domain.trim()}>
                {busy ? <><span className="button-spinner" /> ANALİZ EDİLİYOR</> : <>ANALİZİ BAŞLAT <span>↗</span></>}
              </button>
            </form>
            <div className="search-foot"><span><i /> Dört modül · Tek değerlendirme</span><span>ÖRNEK: <button type="button" onClick={() => setDomain("github.com")}>github.com</button></span></div>
            {error && <div className="inline-alert error"><strong>İşlem tamamlanamadı</strong><span>{error}</span><button onClick={() => setError("")} aria-label="Kapat">×</button></div>}
            {notice && <div className="inline-alert success"><span>{notice}</span><button onClick={() => setNotice("")} aria-label="Kapat">×</button></div>}
          </div>

          <div className="hero-visual" aria-label="Dijital ağ bağlantılarını temsil eden küresel görselleştirme">
            <div className="visual-caption"><span className="visual-live-dot" /> GLOBAL NETWORK INTELLIGENCE</div>
            <div className="globe-aura" />
            <div className="globe-orbit orbit-one" />
            <div className="globe-orbit orbit-two" />
            <div className="globe-core">
              <div className="globe-grid" />
              <svg className="globe-map" viewBox="0 0 420 420" role="img" aria-label="Dünya üzerindeki ağ bağlantıları">
                <defs>
                  <radialGradient id="planetFill" cx="34%" cy="27%" r="75%">
                    <stop offset="0%" stopColor="#1b658e" stopOpacity=".65" />
                    <stop offset="62%" stopColor="#112c55" stopOpacity=".9" />
                    <stop offset="100%" stopColor="#071323" />
                  </radialGradient>
                  <linearGradient id="planetStroke" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" stopColor="#4ce4e7" />
                    <stop offset="52%" stopColor="#567bff" />
                    <stop offset="100%" stopColor="#c25cff" />
                  </linearGradient>
                  <clipPath id="planetClip"><circle cx="210" cy="210" r="168" /></clipPath>
                </defs>
                <circle cx="210" cy="210" r="168" fill="url(#planetFill)" stroke="url(#planetStroke)" strokeWidth="1.4" />
                <g clipPath="url(#planetClip)" fill="none" stroke="#72c9e2" strokeOpacity=".23">
                  <ellipse cx="210" cy="210" rx="168" ry="59" />
                  <ellipse cx="210" cy="210" rx="168" ry="111" />
                  <ellipse cx="210" cy="210" rx="61" ry="168" />
                  <ellipse cx="210" cy="210" rx="116" ry="168" />
                  <path d="M35 210h350M48 145h324M48 275h324" />
                  <path d="M210 42c-48 45-76 104-76 168s28 123 76 168M210 42c48 45 76 104 76 168s-28 123-76 168" />
                </g>
                <g clipPath="url(#planetClip)" fill="none" stroke="url(#planetStroke)" strokeWidth="1.5" strokeOpacity=".9">
                  <path d="M95 165 Q155 75 220 160 T330 105" />
                  <path d="M70 250 Q155 170 240 245 T355 205" />
                  <path d="M120 320 Q185 255 270 300 T350 280" />
                  <path d="M110 112 Q165 210 275 155 T345 120" />
                </g>
                <g clipPath="url(#planetClip)" fill="#6af2e5">
                  <circle cx="95" cy="165" r="4" /><circle cx="220" cy="160" r="4.5" /><circle cx="330" cy="105" r="3.5" />
                  <circle cx="70" cy="250" r="3" /><circle cx="240" cy="245" r="4" /><circle cx="355" cy="205" r="3.5" />
                  <circle cx="120" cy="320" r="3" /><circle cx="270" cy="300" r="4" /><circle cx="345" cy="120" r="2.8" />
                </g>
              </svg>
              <div className="globe-center-mark"><ShieldMark /></div>
            </div>
            <div className="orbit-node node-top"><span /> DNS SIGNAL <b>LIVE</b></div>
            <div className="orbit-node node-side"><span /> NETWORK MAP <b>ASN</b></div>
            <div className="orbit-node node-bottom"><span /> TRUST ANALYSIS <b>ITI</b></div>
            <div className="visual-footnote">MAPPING DIGITAL INFRASTRUCTURE</div>
          </div>
        </section>

        {tab === "overview" && assessment && (
          <section className="assessment-summary" aria-live="polite">
            <div className="section-overline">UNIFIED ASSESSMENT</div>
            <h2>{assessment.display_target}</h2>
            <p>Durum: {statusText(assessment.status)} · {assessment.modules.filter(m => m.execution_status === "completed").length}/4 tamamlandı</p>
            <p>Genel risk: {scoreText(assessment.trust.risk_score)} · Güven skoru: {scoreText(assessment.trust.trust_score)}</p>

{assessment.trust.status === "not_assessable" && (
  <p>
    Ortak risk ve güven skoru hesaplanamadı.
    Dört modülün de yeterli veriyle tamamlanması gerekiyor.
    Mevcut modül sonuçları aşağıda gösterilmektedir.
  </p>
)}

{assessment.trust.status === "not_calculated" && (
  <p>Ortak skor henüz hesaplanmadı.</p>
)}

{assessment.trust.status === "calculated" && (
  <p>
    Veri güvenilirliği: {scoreText(assessment.trust.confidence_score)}
    {" · "}
    Skor modeli: {assessment.trust.score_model_version}
    {" · "}
    Her modülün ağırlığı: %25
  </p>
)}
            <div className="assessment-grid">
              {assessment.modules.map(m => <article key={m.module_run_id}>
                <h3>{m.module.toUpperCase()}</h3>
                <strong>{scoreText(m.risk_score)}</strong><p>Risk puanı</p>
                <p>Durum: {statusText(m.execution_status)} · Kayıt: {m.persistence_status}</p>
                <p>Veri güvenilirliği: {scoreText(m.confidence_score)}</p>
                <p>Bulgu referansı: {m.finding_ids.length} · Kanıt referansı: {m.evidence_ids.length}</p>
                {m.error_code && <p>Hata: {m.error_code}</p>}
                {m.module === "behavior" && m.persistence_status === "saved" && <button type="button" onClick={() => navigate("behavior")}>Kayıtlı Behavior raporu</button>}
              </article>)}
            </div>
            <details><summary>Assessment ID</summary><code>{assessment.assessment_id}</code></details>
          </section>
        )}
        {(!assessment || tab !== "overview") && (analysis ? (
          <section className="analysis-workspace" aria-live="polite">
            <div className="workspace-heading">
              <div><div className="section-overline">INTELLIGENCE REPORT / {analysis.status === "completed" ? "FINAL RESULT" : "LIVE ANALYSIS"}</div><h2>{analysis.domain}</h2><p>Önceki Infrastructure analizi; ortak değerlendirme değildir.</p></div>
              <div className={"analysis-state " + analysis.status}><span /> {statusText(analysis.status)}</div>
            </div>

            {activeStatuses.has(analysis.status) ? (
              <div className="processing-panel">
                <div className="processing-orbit"><div /><span>ITI</span></div>
                <div><div className="section-overline">ANALYSIS ENGINE</div><h3>Altyapı sinyalleri toplanıyor</h3><p>DNS kayıtları ve ağ sağlayıcısı bilgileri inceleniyor. Sonuçlar otomatik olarak güncellenecek.</p></div>
                <div className="processing-live"><i /> LIVE SCAN</div>
              </div>
            ) : (
              <>
                <div className="score-overview">
                  <div className="risk-visual">
                    <div className="section-overline">OBSERVED RISK / 01</div>
                    <div className="risk-ring-wrap">
                      <svg className="risk-ring" viewBox="0 0 220 220" role="img" aria-label={"Risk puanı " + (riskScore == null ? "hesaplanamadı" : Math.round(riskScore) + " / 100")}>
                        <defs><linearGradient id="riskGradient" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stopColor="#48e7db" /><stop offset="55%" stopColor="#4a8dff" /><stop offset="100%" stopColor="#b26aff" /></linearGradient></defs>
                        <circle className="ring-track" cx="110" cy="110" r="88" />
                        <circle className="ring-progress" cx="110" cy="110" r="88" strokeDasharray="552.92" strokeDashoffset={riskScore == null ? 552.92 : 552.92 * (1 - Math.max(0, Math.min(100, riskScore)) / 100)} />
                      </svg>
                      <div className="ring-label"><span>RİSK PUANI</span><strong>{riskScore == null ? "—" : Math.round(riskScore)}</strong><small>/ 100</small></div>
                    </div>
                    <div className={"risk-status " + riskTone}>{riskScore == null ? "Değerlendirilemedi" : riskScore < 25 ? "Düşük risk göstergesi" : riskScore < 50 ? "Orta düzey risk" : riskScore < 75 ? "Yüksek risk" : "Kritik risk göstergesi"}</div>
                    <p className="risk-disclaimer">Bu puan, incelenen altyapıdaki risk işaretlerini gösterir. Tek başına sitenin güvenli veya zararlı olduğunu kanıtlamaz.</p>
                  </div>

                  <div className="interpretation-panel">
                    <div className="interpretation-topline"><span className="section-overline">EXECUTIVE INTERPRETATION</span><span className={"interpretation-pill " + interpretation?.tone}>{interpretation?.tone === "good" ? "OLUMLU SİNYAL" : "DEĞERLENDİRME"}</span></div>
                    <h3>{interpretation?.title}</h3>
                    <p className="interpretation-message">{interpretation?.message}</p>
                    <div className="next-step-line"><span className="next-step-icon">↗</span><div><strong>Önerilen sonraki adım</strong><p>{interpretation?.next}</p></div></div>
                    <div className="confidence-block">
                      <div className="confidence-heading"><span>ANALİZ VERİSİNİN GÜVENİLİRLİĞİ</span><strong>{confidenceScore == null ? "—" : Math.round(confidenceScore) + "/100"}</strong></div>
                      <div className="confidence-track"><span style={{ width: Math.max(0, Math.min(100, confidenceScore ?? 0)) + "%" }} /></div>
                      <p>{confidenceExplanation(confidenceScore)}</p>
                    </div>
                  </div>

                  <div className="finding-totals">
                    <div className="section-overline">SIGNAL SUMMARY</div>
                    <div className="total-number">{findings.length.toString().padStart(2, "0")}</div>
                    <span>Toplam bulgu</span>
                    <div className="signal-bar"><i style={{ width: (findings.length ? infoCount / findings.length * 100 : 0) + "%" }} /><b style={{ width: (findings.length ? reviewCount / findings.length * 100 : 0) + "%" }} /></div>
                    <div className="signal-legend"><span><i className="legend-info" /> {infoCount} bilgilendirme</span><span><i className="legend-review" /> {reviewCount} inceleme</span></div>
                    <div className="scan-meta"><span>Analiz zamanı</span><strong>{formatDate(analysis.completed_at || analysis.created_at)}</strong></div>
                  </div>
                </div>

                <div className="intelligence-tabs" role="tablist" aria-label="Analiz bölümleri">
                  {([
                    ["overview", "Overview", "01"],
                    ["infrastructure", "Infrastructure", "02"],
                    ["findings", "Indicators", "03"],
                    ["evidence", "Evidence", "04"],
                  ] as [Tab, string, string][]).map(([key, title, number]) => (
                    <button key={key} role="tab" aria-selected={tab === key} className={tab === key ? "active" : ""} onClick={() => setTab(key)}>
                      <span>{number}</span>{title}
                    </button>
                  ))}
                  <span className="tabs-context">DOMAIN INTELLIGENCE / {analysis.domain.toUpperCase()}</span>
                </div>

                {tab === "overview" && (
                  <div className="intelligence-content overview-content">
                    <section className="overview-narrative">
                      <div className="section-overline">WHAT THIS MEANS</div>
                      <h3>Bu analiz bize ne söylüyor?</h3>
                      <p>{analysis.summary || interpretation?.message}</p>
                      <div className="meaning-points">
                        <div><span className="meaning-index">A</span><div><strong>Risk ve güvenilirlik birbirinden farklıdır.</strong><p>Risk puanı teknik risk işaretlerini, güvenilirlik puanı ise değerlendirmede kullanılan verilerin kalitesini anlatır.</p></div></div>
                        <div><span className="meaning-index">B</span><div><strong>Bilgilendirme bulguları tehdit değildir.</strong><p>IPv6 kullanılmaması veya geçmiş tarama bulunmaması tek başına güvenlik açığı anlamına gelmez.</p></div></div>
                      </div>
                    </section>
                    <section className="trend-section">
                      <div className="trend-heading"><div><div className="section-overline">RISK EVOLUTION</div><h3>Risk eğilimi</h3></div><span>{domainHistory.length} kayıt</span></div>
                      {trendPoints.length > 1 ? (
                        <div className="trend-chart">
                          <div className="chart-scale"><span>100</span><span>50</span><span>0</span></div>
                          <svg viewBox="0 0 600 150" preserveAspectRatio="none" role="img" aria-label="Geçmiş analizlerin risk puanı grafiği">
                            <defs><linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#43d9dd" stopOpacity=".24" /><stop offset="100%" stopColor="#43d9dd" stopOpacity="0" /></linearGradient></defs>
                            <path className="chart-area" d={"M " + trendPath + " L 576 145 L 24 145 Z"} />
                            <polyline className="chart-line" points={trendPath} />
                            {trendPoints.map((point, index) => <circle key={index} className="chart-point" cx={point.x} cy={point.y} r="4" />)}
                          </svg>
                          <div className="chart-dates"><span>{formatDate(domainHistory[0]?.created_at)}</span><span>{formatDate(domainHistory[domainHistory.length - 1]?.created_at)}</span></div>
                        </div>
                      ) : (
                        <div className="trend-empty"><span className="trend-empty-mark">⌁</span><strong>Karşılaştırma için daha fazla tarama gerekiyor</strong><p>Aynı alan adını farklı zamanlarda yeniden analiz ettiğinizde risk değişimini burada görebilirsiniz. Şimdilik geçmişe dayalı bir eğilim hesaplanamıyor.</p></div>
                      )}
                    </section>
                  </div>
                )}

                {tab === "findings" && (
                  <div className="intelligence-content">
                    <div className="technical-intro"><div><div className="section-overline">OBSERVED INDICATORS</div><h3>Analiz bulguları</h3></div><p>Her bulgu, bir kontrol sonucunu açıklar. Bilgi etiketli kayıtlar altyapı özelliğidir; otomatik olarak tehdit veya güvenlik açığı anlamına gelmez.</p></div>
                    {findings.length ? (
                      <div className="finding-stream">
                        {findings.map((finding, index) => {
                          const guide = explainFinding(finding);
                          return (
                            <article className="finding-entry" key={finding.id}>
                              <div className="finding-index">{String(index + 1).padStart(2, "0")}</div>
                              <div className="finding-main">
                                <div className="finding-meta"><span className={"severity-tag " + finding.severity}>{severityLabel(finding.severity)}</span><span>{categoryLabel(finding.category)}</span><code>{finding.code}</code></div>
                                <h3>{guide.title}</h3>
                                <p className="finding-meaning">{guide.meaning}</p>
                                <div className="finding-explanations">
                                  <div><strong>Neden bu sonucu gördüm?</strong><p>{guide.why}</p></div>
                                  <div><strong>Ne yapmalıyım?</strong><p>{guide.next}</p></div>
                                </div>
                                <details className="technical-details"><summary>Teknik ayrıntılar ve ham gerekçe</summary><p>{finding.rationale}</p>{finding.affected.length > 0 && <p>İlgili kayıtlar: {finding.affected.join(", ")}</p>}</details>
                              </div>
                            </article>
                          );
                        })}
                      </div>
                    ) : <EmptyMessage text="Bu analiz için bulgu kaydı bulunamadı." />}
                  </div>
                )}

                {tab === "evidence" && (
                  <div className="intelligence-content">
                    <div className="technical-intro"><div><div className="section-overline">VERIFIABLE SOURCES</div><h3>Kanıtlar ve veri kaynakları</h3></div><p>Buradaki kayıtlar, analiz bulgularının hangi gerçek DNS ve internet yönlendirme verilerine dayandığını gösterir.</p></div>
                    {evidence?.source_summary?.length ? (
                      <div className="source-ribbon">
                        {evidence.source_summary.map((source) => (
                          <div key={source.source_code}><span>{sourceLabel(source.source_code)}</span><strong>{source.evidence_count}</strong><small>{source.entity_count} ilgili kayıt</small><p>{sourceExplanation(source.source_code)}</p></div>
                        ))}
                      </div>
                    ) : null}
                    {evidence?.items.length ? (
                      <div className="evidence-stream">
                        {evidence.items.map((item, index) => (
                          <article className="evidence-entry" key={item.id}>
                            <span className="evidence-number">{String(index + 1).padStart(2, "0")}</span>
                            <div><div className="finding-meta"><span className={"severity-tag " + item.severity}>{severityLabel(item.severity)}</span><code>{item.finding_code || "EVIDENCE"}</code></div><h4>{sourceLabel(item.source)}</h4><p>{sourceExplanation(item.source)}</p><div className="evidence-raw-summary">{item.description}</div><details className="technical-details"><summary>Ham kanıt kaydını göster</summary><pre>{JSON.stringify(item.raw || {}, null, 2)}</pre></details></div>
                            <time>{formatDate(item.observed_at)}</time>
                          </article>
                        ))}
                      </div>
                    ) : <EmptyMessage text="Bu analiz için kanıt kaydı bulunamadı." />}
                  </div>
                )}
              </>
            )}
          </section>
        ) : (
          <section className="empty-workspace">
            <div className="empty-orbit"><div className="empty-orbit-inner"><ShieldMark /></div><span className="empty-orbit-point one" /><span className="empty-orbit-point two" /><span className="empty-orbit-point three" /></div>
            <div className="section-overline">YOUR INTELLIGENCE WORKSPACE</div>
            <h2>Her domain bir hikâye anlatır.</h2>
            <p>Bir alan adı girerek altyapı kayıtlarını, risk göstergelerini ve doğrulanabilir kanıtları keşfetmeye başlayın.</p>
            <div className="empty-workspace-steps"><span>01 <b>Alan adını gir</b></span><i /><span>02 <b>Gerçek veriyi analiz et</b></span><i /><span>03 <b>Sonucu keşfet</b></span></div>
          </section>
        ))}

        <footer className="iti-footer"><span>INTERNET TRUST INTELLIGENCE</span><span>DOMAIN INTELLIGENCE ENGINE <i /> BUILT FOR CLARITY</span></footer>
      </main>

      <aside className="history-rail">
        {tab === "overview" && (
  <>
    <div className="history-rail-heading">
      <div>
        <span className="section-overline">UNIFIED HISTORY</span>
        <h3>Ortak değerlendirmeler</h3>
      </div>
      <button
        onClick={() => void refreshAssessmentHistory()}
        aria-label="Ortak geçmişi yenile"
      >
        ↻
      </button>
    </div>

    {assessmentHistoryLoading ? (
      <div className="rail-empty">Geçmiş yükleniyor…</div>
    ) : assessmentHistoryError ? (
      <div className="rail-error">{assessmentHistoryError}</div>
    ) : assessmentHistory.length ? (
      <div className="rail-history-list">
        {assessmentHistory.map((item) => (
          <button
            key={item.assessment_id}
            className={"rail-history-item " +
              (assessment?.assessment_id === item.assessment_id
                ? "selected" : "")}
            onClick={() => void selectAssessment(item)}
            disabled={busy}
          >
            <span className={"history-indicator " + item.status} />
            <span className="rail-history-copy">
              <strong>{item.display_target}</strong>
              <small>{statusText(item.status)}</small>
            </span>
            <span className="rail-history-score">
              {scoreText(item.trust.risk_score)}
            </span>
          </button>
        ))}
      </div>
    ) : (
      <div className="rail-empty">
        Henüz kayıtlı ortak değerlendirme yok.
      </div>
    )}
  </>
)}
        <div className="history-rail-heading"><div><span className="section-overline">RECENT ACTIVITY</span><h3>Infrastructure history</h3></div><button onClick={() => void refreshHistory()} aria-label="Analiz geçmişini yenile" title="Yenile">↻</button></div>
        {historyLoading ? <div className="rail-empty">Analiz geçmişi yükleniyor…</div> : history.length ? (
          <div className="rail-history-list">
            {history.map((item) => (
              <button key={item.id} className={"rail-history-item " + (analysis?.id === item.id ? "selected" : "")} onClick={() => void selectAnalysis(item)} aria-pressed={analysis?.id === item.id}>
                <span className={"history-indicator " + item.status} />
                <span className="rail-history-copy"><strong>{item.domain}</strong><small>{formatDate(item.created_at)}</small></span>
                <span className="rail-history-score">{item.risk.score == null ? "—" : Math.round(item.risk.score)}</span>
              </button>
            ))}
          </div>
        ) : historyError ? <div className="rail-error"><strong>Geçmiş yüklenemedi</strong><p>{historyError}</p></div> : <div className="rail-empty">Henüz kayıtlı analiz yok.</div>}
        <div className="rail-history-foot">Son 10 analiz gösteriliyor.</div>
        <div className="rail-methodology"><div className="section-overline">SCORING NOTE</div><p>Risk puanı altyapı göstergelerini, güvenilirlik puanı ise analiz verisinin kalitesini açıklar. İki puan birbirinin yerine geçmez.</p></div>
      </aside>
    </div>
  );
}

function ShieldMark() {
  return <svg viewBox="0 0 40 44" aria-hidden="true"><path d="M20 2 35 8v12c0 10-6 17-15 22C11 37 5 30 5 20V8L20 2Z" fill="none" stroke="currentColor" strokeWidth="2" /><path d="m13 22 5 5 10-12" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}

function NavIcon({ type }: { type: string }) {
  const paths: Record<string, string> = {
    grid: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
    globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm-8 9h16M12 3c2.5 2.5 3.5 5.5 3.5 9S14.5 18.5 12 21c-2.5-2.5-3.5-5.5-3.5-9S9.5 5.5 12 3Z",
    network: "M12 5v5m0 4v5M5 12h14M12 12 5 5m7 7 7-7M12 12l7 7m-7-7-7 7",
    layers: "m12 3 9 5-9 5-9-5 9-5Zm-9 9 9 5 9-5M3 16l9 5 9-5",
    shield: "M12 3 3.8 6v5c0 4.6 3.8 8.2 8.2 10 4.4-1.8 8.2-5.4 8.2-10V6ZM9 12l2 2 4-4",
    radar: "M12 12 19 5M12 3v2m9 7h-2M12 21v-2M3 12h2M5.6 5.6 7 7m10 10 1.4 1.4M12 7a5 5 0 1 0 5 5",
    file: "M7 3h7l5 5v13H7zM14 3v5h5M10 13h6M10 17h6",
    chart: "M4 19V5m0 14h17M7 15l4-4 3 2 6-7",
    settings: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Zm0-5v2m0 14v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M3 12h2m14 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
  };
  return <svg className="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[type] || paths.grid} /></svg>;
}

function StatusLine({ title, status, detail }: { title: string; status: string; detail?: string }) {
  const text = status === "online" ? "Bağlı" : status === "checking" ? "Kontrol ediliyor" : status === "unconfigured" ? "Yapılandırılmadı" : status === "auth-error" ? "API anahtarı gerekli" : "Bağlantı yok";
  return <div className="connection-line" title={detail || text}><span className={"connection-dot " + status} /><span>{title}</span><small>{text}</small></div>;
}

function EmptyMessage({ text }: { text: string }) {
  return <div className="content-empty"><span>⌁</span><p>{text}</p></div>;
}
