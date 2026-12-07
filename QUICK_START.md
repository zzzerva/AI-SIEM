# 🚀 AI-SIEM Hızlı Başlangıç Kılavuzu

## 📋 Sistem Gereksinimleri

- **Python**: 3.11.6
- **İşletim Sistemi**: Windows 11
- **RAM**: En az 4GB
- **Disk Alanı**: En az 2GB boş alan

## ⚡ Hızlı Kurulum

### 1. Paketleri Yükleyin
```bash
pip install -r requirements.txt
```

### 2. Sistemi Test Edin
```bash
python test_system.py
```

### 3. Demo Çalıştırın
```bash
python demo.py
```

### 4. Web Arayüzünü Başlatın
```bash
streamlit run web/main.py
```

### 5. Tam Sistemi Başlatın
```bash
python start_siem.py
```

## 🎯 Temel Özellikler

### 📊 Log Toplama
- **Windows Event Logs**: Security, System, Application
- **Firewall Logları**: Windows Defender entegrasyonu
- **Gerçek Zamanlı**: Sürekli log toplama

### 🤖 Yapay Zeka Anomali Tespiti
- **Isolation Forest**: Hızlı anomali tespiti
- **One-Class SVM**: Hassas anomali tespiti
- **Autoencoder**: Derin öğrenme tabanlı tespit

### 🌐 Web Arayüzü
- **Streamlit Dashboard**: Modern ve kullanıcı dostu
- **Gerçek Zamanlı Görselleştirme**: Canlı log akışı
- **Anomali Raporlama**: Detaylı analiz sonuçları

## 📁 Proje Yapısı

```
AI-SIEM/
├── collectors/          # Log toplayıcılar
│   └── windows_log_collector.py
├── processors/          # Veri işleme
│   └── data_processor.py
├── ml/                  # Makine öğrenmesi
│   └── anomaly_detector.py
├── web/                 # Web arayüzü
│   └── main.py
├── utils/               # Yardımcı fonksiyonlar
│   ├── config_loader.py
│   └── logger.py
├── config/              # Konfigürasyon
│   └── config.yaml
├── data/                # Veri depolama
│   ├── logs/
│   └── training/
├── start_siem.py        # Ana başlatma scripti
├── demo.py              # Demo scripti
└── test_system.py       # Test scripti
```

## 🔧 Konfigürasyon

Ana konfigürasyon dosyası: `config/config.yaml`

### Önemli Ayarlar:
- **Log Toplama Aralığı**: 5 saniye
- **Web Arayüzü Portu**: 8501
- **Anomali Tespit Eşiği**: 0.1 (10%)

## 📊 Kullanım Senaryoları

### 1. Geliştirme/Test Ortamı
```bash
# Demo verisi ile test
python demo.py

# Web arayüzünü aç
streamlit run web/main.py
```

### 2. Üretim Ortamı
```bash
# Tam sistemi başlat
python start_siem.py
```

### 3. Sadece Log Toplama
```bash
python collectors/windows_log_collector.py
```

### 4. Sadece Anomali Tespiti
```bash
python ml/anomaly_detector.py
```

## 🚨 Anomali Tespiti

Sistem şu tür anomali tespit eder:
- **Başarısız Giriş Denemeleri**: Event ID 4625
- **Ayrıcalık Yükseltme**: Event ID 4672
- **Şüpheli İşlem Oluşturma**: Event ID 4688
- **Güvenlik Politikası Değişiklikleri**: Event ID 4719
- **Özel Ayrıcalık Atamaları**: Event ID 4964

## 📈 Performans Metrikleri

### Test Sonuçları:
- **Log Toplama**: ✅ Çalışıyor
- **Veri İşleme**: ✅ Çalışıyor
- **Anomali Tespiti**: ✅ Çalışıyor
- **Web Arayüzü**: ✅ Çalışıyor

### Demo Sonuçları:
- **Toplam Log**: 55
- **Tespit Edilen Anomali**: 15
- **Anomali Oranı**: %27.27

## 🔍 Sorun Giderme

### Yaygın Sorunlar:

1. **Paket Yükleme Hatası**
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

2. **Windows Event Log Erişim Hatası**
   - Yönetici olarak çalıştırın
   - Windows Event Log servisinin çalıştığından emin olun

3. **Web Arayüzü Açılmıyor**
   ```bash
   streamlit run web/main.py --server.port 8501
   ```

4. **Model Eğitimi Hatası**
   - Yeterli veri olduğundan emin olun
   - `python demo.py` ile test verisi oluşturun

## 📞 Destek

Sorun yaşarsanız:
1. `test_system.py` çalıştırın
2. Log dosyalarını kontrol edin
3. Konfigürasyonu gözden geçirin

## 🎉 Başarı!

Sistem başarıyla kuruldu ve çalışıyor! 

**Sonraki Adımlar:**
1. Web arayüzünü açın: `http://localhost:8501`
2. Gerçek log verilerini toplamaya başlayın
3. Anomali tespit modellerini eğitin
4. Güvenlik olaylarını izleyin

**Güvenlik Notu:** Bu sistem eğitim amaçlıdır. Üretim ortamında kullanmadan önce güvenlik testlerinden geçirin. 