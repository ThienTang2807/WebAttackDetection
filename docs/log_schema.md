# Schema log và cảnh báo SOC

**Phạm vi:** sự kiện phân tích do ứng dụng cục bộ ghi vào SQLite, bảng `analysis_history`. Mỗi bản ghi ứng với một lần dự đoán thành công. Khi model chưa sẵn sàng hoặc đầu vào không hợp lệ, ứng dụng trả lỗi và không tạo sự kiện phân tích.

Schema này đã được triển khai nhất quán trong checkout hiện tại. Biên bản trao đổi/đồng thuận của Tăng Thiện và cả nhóm chưa có trong workspace, nên cần xác nhận trước khi nhóm tích hợp vào nhánh chung.

## Trường dữ liệu

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `id` | integer | ID nội bộ của sự kiện, khóa chính tăng dần |
| `created_at` | text UTC | Thời gian UTC theo ISO 8601, mặc định do SQLite tạo |
| `payload` | text | Đầu vào sau khi che một số giá trị nhạy cảm dạng `key=value` |
| `label` | enum | `Benign`, `SQLi` hoặc `XSS` do predictor trả về |
| `confidence` | real/null | Confidence của model trong [0, 1], null nếu model không cung cấp |
| `request_id` | text | Mã ngẫu nhiên của HTTP request, trả thêm qua header `X-Request-ID` |
| `session_id` | text | Mã ngẫu nhiên trong Flask session để nhóm request cùng phiên |
| `status` | text | Trạng thái xử lý sự kiện, hiện là `completed` sau khi model dự đoán thành công |
| `priority` | enum | `INFO`, `REVIEW`, `NORMAL` hoặc `HIGH`, theo quy tắc ở dưới |
| `alert_status` | enum | `not_applicable`, `open`, `reviewed` hoặc `resolved` |

Ứng dụng thêm cột khi mở database được tạo theo schema MVP cũ. Migration giữ nguyên các hàng hiện có và gán mặc định `completed`, `INFO`, `not_applicable` cho trường mới.

## Quy tắc ưu tiên hàng đợi

| Nhãn | Confidence | Ưu tiên | Trạng thái ban đầu | Cách hiểu |
|---|---:|---|---|---|
| Benign | mọi giá trị hợp lệ | INFO | not_applicable | Không phát cảnh báo |
| SQLi hoặc XSS | null hoặc < 0,60 | REVIEW | open | Yêu cầu người vận hành xem lại nhãn có độ tin cậy thấp |
| SQLi hoặc XSS | từ 0,60 đến < 0,85 | NORMAL | open | Đưa vào hàng đợi xử lý thông thường |
| SQLi hoặc XSS | ≥ 0,85 | HIGH | open | Đưa lên trước trong hàng đợi xử lý |

Confidence biểu thị mức tin cậy mà model gán cho nhãn. `priority` chỉ sắp thứ tự xem xét dựa trên nhãn và confidence; nó không đo xác suất bị khai thác, mức độ ảnh hưởng hay thiệt hại. Nhóm cần hiệu chỉnh ngưỡng bằng dữ liệu validation và quy trình vận hành trước khi dùng ngoài lab.

Trạng thái cảnh báo cho phép `open → reviewed → resolved`, hoặc `open → resolved`. Trạng thái `resolved` kết thúc luồng hiện tại. Các thao tác từ giao diện yêu cầu CSRF token.

## Bảo vệ dữ liệu

- Câu SQL dùng tham số; template Jinja giữ autoescape khi hiển thị payload.
- Database che các key `password`, `passwd`, `pwd`, `token`, `access_token`, `session`, `sessionid`, `cookie`, `api_key` và `apikey` theo dạng `key=value`.
- Alert log chỉ chứa ID, nhãn, confidence, mã request/session, ưu tiên và trạng thái; không đưa payload vào Python application log.
- Quy tắc che hiện tại không xử lý đầy đủ giá trị trong JSON, header nhiều dòng, định dạng mã hóa hoặc tên trường bí danh. Không gửi dữ liệu thật/PII vào lab và không coi cơ chế này là DLP tổng quát.
- `request_id` và `session_id` là mã tương quan ngẫu nhiên, không phải danh tính người dùng. Ứng dụng chưa có đăng nhập hoặc phân quyền.

## Truy vấn và thống kê

Dashboard đếm Benign/SQLi/XSS trên toàn bộ bảng, tổng hợp số lượt theo ngày UTC và hiển thị tối đa 100 sự kiện gần nhất. Các số liệu chỉ mô tả dữ liệu đã ghi, không tự đại diện cho precision, recall hoặc lưu lượng production.
