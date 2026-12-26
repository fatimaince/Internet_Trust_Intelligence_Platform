#!/usr/bin/env bash
# Tüm migration'ları sırayla tek dosyada birleştirir (Supabase SQL Editor'e tek seferde yapıştırmak için).
cd "$(dirname "$0")"
cat migrations/*.sql > all_migrations.sql
echo "all_migrations.sql oluşturuldu"
