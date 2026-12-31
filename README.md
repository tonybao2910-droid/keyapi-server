# KeyAPI — cổng API key gắn UDID (free, không cần thẻ)

## Có gì
- Trang quản trị `/admin`: tạo key, xem key, `+30 ngày`, reset thiết bị, thu hồi, xoá.
- API client:
  - `POST /api/v1/activate` `{key, udid}` → gắn key vào UDID, trả `token`
  - `POST /api/v1/verify` `{token}` → kiểm tra còn hiệu lực
  - `POST /api/v1/check` `{key}` → xem hạn mà không gắn thiết bị
  - `GET  /api/v1/time` → giờ server (chống lùi đồng hồ)
- Key dạng `TK-XXXX-XXXX-XXXX-XXXX` có 1 ký tự checksum → client tự bắt lỗi gõ sai offline.

## Chống crack (những gì có thật)
1. **UDID binding**: mỗi key giới hạn `max_devices` (mặc định 1). Đổi máy → báo `key_da_gan_thiet_bi_khac`.
2. **Token HMAC-SHA256**, hạn ngắn (`KEYAPI_TOKEN_TTL`, mặc định 6h) → verify lại định kỳ.
3. **Kiểm tra phía server mỗi lần mở app**: thu hồi/hết hạn có hiệu lực ngay, không cần update app.
4. **Header `X-Signature` + `X-Nonce`** (bật khi đặt `KEYAPI_CLIENT_SECRET`): app kiểm tra chữ ký trả về
   → chặn kiểu crack "chặn domain, trả JSON giả" bằng hosts file.
5. **Giờ server** trong `X-Server-Time`: app so với giờ máy, lệch nhiều → coi như bị lùi đồng hồ.
6. Token lưu **Keychain** (iOS) / file ẩn (PC), không lưu plaintext trong UserDefaults.
7. Rate limit theo IP cho `/activate` và `/verify`.

> Nói thật: không có gì chống crack 100% trên client. Cái trên khiến crack phải sửa binary
> (mất thời gian) chứ không phải đổi hosts file là xong.

## Deploy 0 đồng (không cần thẻ)
### Render (dễ nhất)
1. Đẩy thư mục này lên 1 repo GitHub (có thể private).
2. render.com → New → **Web Service** → chọn repo → Plan **Free**.
3. Build: `pip install -r requirements.txt`
   Start: `gunicorn -w 2 -b 0.0.0.0:$PORT --timeout 60 app:app`
4. Environment → thêm `ADMIN_PASSWORD` (bắt buộc), `KEYAPI_SECRET` (random 32+ ký tự),
   tuỳ chọn `KEYAPI_CLIENT_SECRET`.
5. Xong. ⚠️ Free tier **ngủ sau 15 phút** không truy cập → mở lần đầu chậm ~40s.
   Giữ nó thức: dùng cron-job.org (free) ping `https://<app>.onrender.com/api/v1/health` mỗi 5 phút.
6. ⚠️ Ổ đĩa Render free là tạm thời → **SQLite có thể mất khi redeploy/restart lâu**.
   Muốn bền: dùng Postgres free (Neon / Supabase) — nói Giáo sư, đổi 15 dòng là xong.

### Docker / VPS
```bash
docker build -t keyapi .
docker run -d --name keyapi -p 8000:8000 \
  -e ADMIN_PASSWORD=matkhau -e KEYAPI_SECRET=$(openssl rand -hex 24) \
  -v $(pwd)/data:/app keyapi
```

### Chạy thử ở máy
```bash
pip install -r requirements.txt
ADMIN_PASSWORD=123456 python app.py
# mở http://127.0.0.1:8000/admin
```

## Nhúng vào client
- PC / Python: `client_example.py` (đã có sẵn `KeyGate`).
- iOS / IPA: `ios_snippet.swift` — chép `KeyGate.swift` vào project, đổi `baseURL`,
  gọi `KeyGate.shared.verify()` khi mở app, chưa có token thì hiện ô nhập key.

## Bảng lỗi client cần hiểu
| error | nghĩa |
|---|---|
| `key_khong_ton_tai` | key chưa có trong DB |
| `key_da_thu_hoi` | admin đã thu hồi |
| `key_het_han` | quá hạn |
| `key_da_gan_thiet_bi_khac` | key đã bind máy khác (admin bấm Reset để cứu) |
| `token_het_han` | token quá 6h → activate lại bằng key đã lưu |
| `thiet_bi_khong_khop` | token thuộc máy khác (bị copy file token) |
| `rate_limited` | thử quá nhanh |
