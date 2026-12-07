# AI-SIEM: Yapay Zeka Destekli SIEM Sistemi

Windows 11 üzerinde çalışan, log toplama, görselleştirme ve yapay zeka destekli anomali tespiti yapabilen SIEM (Security Information and Event Management) sistemi.

## 🎯 Özellikler

- **Log Toplama**: Windows Event Logs, System logs, Application logs
- **Gerçek Zamanlı İşleme**: Kafka ve WebSocket desteği
- **Yapay Zeka Anomali Tespiti**: Isolation Forest, One-Class SVM, Autoencoder
- **Görselleştirme**: Streamlit tabanlı modern web arayüzü
- **Veri Analizi**: Pandas ve NumPy ile güçlü veri işleme

## 📁 Proje Yapısı

```
AI-SIEM/
├── collectors/          # Log toplayıcılar
├── processors/          # Veri işleme modülleri
├── ml/                  # Makine öğrenmesi modelleri
├── web/                 # Web arayüzü
├── data/                # Log verileri
├── config/              # Konfigürasyon dosyaları
└── utils/               # Yardımcı fonksiyonlar
```

## 🚀 Kurulum

1. **Gereksinimleri Yükleyin:**
```bash
pip install -r requirements.txt
```

2. **Konfigürasyonu Ayarlayın:**
```bash
cp config/config.example.yaml config/config.yaml
# config.yaml dosyasını düzenleyin
```

3. **Sistemi Başlatın:**
```bash
# Log toplayıcıyı başlat
python collectors/windows_log_collector.py

# Web arayüzünü başlat
streamlit run web/main.py
```

## 🔧 Kullanım

### Log Toplama
```bash
python collectors/windows_log_collector.py
```

### Web Arayüzü
```bash
streamlit run web/main.py
```

### Anomali Tespiti
```bash
python ml/anomaly_detector.py
```

## 🤖 AI Modelleri

1. **Isolation Forest**: Hızlı anomali tespiti
2. **One-Class SVM**: Daha hassas anomali tespiti
3. **Autoencoder**: Derin öğrenme tabanlı anomali tespiti

## 📊 Görselleştirme

- Gerçek zamanlı log akışı
- Anomali tespit grafikleri
- Sistem performans metrikleri
- Güvenlik olayları dashboard'u

## 🔒 Güvenlik

- Log verileri şifrelenmiş olarak saklanır
- Erişim kontrolü ve kimlik doğrulama
- Audit trail ve compliance raporlama

## 📝 Lisans

MIT License

## 🤝 Katkıda Bulunma

1. Fork yapın
2. Feature branch oluşturun (`git checkout -b feature/AmazingFeature`)
3. Commit yapın (`git commit -m 'Add some AmazingFeature'`)
4. Push yapın (`git push origin feature/AmazingFeature`)
5. Pull Request açın 