# Infrastructure Analysis Frontend

## Kurulum

```powershell
cd frontend
npm install
copy .env.example .env.local
```

`frontend/.env.local` içindeki `ITI_API_KEY` değerini `backend/.env` içindeki `API_KEY` ile aynı yapın. Bu değişken `VITE_` ile başlamaz; Vite geliştirme proxy'si API anahtarını sunucu tarafında ekler ve tarayıcıya göndermez.

## Çalıştırma

Önce backend'i `http://localhost:8000` adresinde başlatın. Ardından:

```powershell
cd frontend
npm run dev
```

Arayüz: `http://localhost:5173`

## Üretim derlemesi

```powershell
npm run build
```

Not: Bu API anahtarı ekleme yöntemi yalnızca yerel geliştirme/demo içindir. Üretim ortamında kullanıcı kimlik doğrulaması veya backend-for-frontend kullanılmalıdır.
