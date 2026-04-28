#!/bin/bash

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

show_usage() {
    cat << EOF
用法: $0 [选项]

选项:
    --ca-cert <路径>     CA证书路径 (必需)
    --ca-key <路径>      CA密钥路径 (必需)
    --service <名称>     服务名称 (必需，用于文件名和CN)
    --san <SAN列表>      Subject Alternative Names，多个SAN用逗号分隔
                         例如: DNS:test.example.com,IP:192.168.1.100
    --output-dir <路径>   输出目录 (默认: ./certs)
    --key-size <大小>     密钥大小 (默认: 2048)
    --valid-days <天数>   证书有效期 (默认: 365)
    --batch               批量模式，无需交互确认
    --help                显示此帮助信息

示例:
    # 交互式生成证书
    $0 --ca-cert ca.crt --ca-key ca.key --service my-service \
       --san "DNS:my-service.example.com,DNS:localhost,IP:127.0.0.1"

    # 批量模式
    $0 --ca-cert ca.crt --ca-key ca.key --service my-service \
       --san "DNS:my-service.example.com" --batch
EOF
    exit 1
}

# 默认值
CA_CERT=""
CA_KEY=""
SERVICE_NAME=""
SAN_LIST=""
OUTPUT_DIR="./certs"
KEY_SIZE=2048
VALID_DAYS=365
BATCH_MODE=false

# 解析命令行参数
while [[ $# -gt 0 ]]; do
    case $1 in
        --ca-cert)
            CA_CERT="$2"
            shift 2
            ;;
        --ca-key)
            CA_KEY="$2"
            shift 2
            ;;
        --service)
            SERVICE_NAME="$2"
            shift 2
            ;;
        --san)
            SAN_LIST="$2"
            shift 2
            ;;
        --output-dir)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --key-size)
            KEY_SIZE="$2"
            shift 2
            ;;
        --valid-days)
            VALID_DAYS="$2"
            shift 2
            ;;
        --batch)
            BATCH_MODE=true
            shift
            ;;
        --help)
            show_usage
            ;;
        *)
            log_error "未知参数: $1"
            show_usage
            ;;
    esac
done

# 验证必需参数
if [[ -z "$CA_CERT" || -z "$CA_KEY" || -z "$SERVICE_NAME" ]]; then
    log_error "缺少必需参数"
    show_usage
fi

# 验证CA证书和密钥存在
if [[ ! -f "$CA_CERT" ]]; then
    log_error "CA证书不存在: $CA_CERT"
    exit 1
fi

if [[ ! -f "$CA_KEY" ]]; then
    log_error "CA密钥不存在: $CA_KEY"
    exit 1
fi

# 创建输出目录
mkdir -p "$OUTPUT_DIR"

# 定义输出文件路径
SERVICE_KEY="$OUTPUT_DIR/${SERVICE_NAME}.key"
SERVICE_CSR="$OUTPUT_DIR/${SERVICE_NAME}.csr"
SERVICE_CRT="$OUTPUT_DIR/${SERVICE_NAME}.crt"
SERVICE_PEM="$OUTPUT_DIR/${SERVICE_NAME}.pem"
FULLCHAIN_PEM="$OUTPUT_DIR/${SERVICE_NAME}-fullchain.pem"
SERIAL_FILE="$OUTPUT_DIR/.serial"
CERT_LOG="$OUTPUT_DIR/certificates.log"

# 初始化序列号文件
if [[ ! -f "$SERIAL_FILE" ]]; then
    echo "1000" > "$SERIAL_FILE"
fi

# 显示配置信息
echo "========================================"
echo "证书签发配置"
echo "========================================"
echo "CA证书:       $CA_CERT"
echo "CA密钥:       $CA_KEY"
echo "服务名称:     $SERVICE_NAME"
echo "SAN列表:      $SAN_LIST"
echo "输出目录:     $OUTPUT_DIR"
echo "密钥大小:     $KEY_SIZE"
echo "有效期:       $VALID_DAYS 天"
echo "========================================"

# 确认配置（非批量模式）
if [[ "$BATCH_MODE" == "false" ]]; then
    read -p "请确认以上配置是否正确? (y/n) " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        log_info "操作已取消"
        exit 0
    fi
fi

# 步骤1: 生成私钥
log_info "正在生成私钥: $SERVICE_KEY"
openssl genrsa -out "$SERVICE_KEY" "$KEY_SIZE"
chmod 600 "$SERVICE_KEY"
log_info "私钥已生成"

# 步骤2: 生成CSR
log_info "正在生成CSR: $SERVICE_CSR"

# 创建临时的openssl配置文件用于CSR
TMP_CNF=$(mktemp)
cat > "$TMP_CNF" << EOF
[req]
default_bits = $KEY_SIZE
prompt = no
default_md = sha256
distinguished_name = dn

[dn]
C = CN
ST = Default
L = Default
O = Internal
OU = Services
CN = $SERVICE_NAME

[req_ext]
subjectAltName = $SAN_LIST
EOF

openssl req -new -key "$SERVICE_KEY" -out "$SERVICE_CSR" -config "$TMP_CNF"
rm -f "$TMP_CNF"
log_info "CSR已生成"

# 步骤3: 使用CA签发证书
log_info "正在签发证书: $SERVICE_CRT"

# 读取序列号
SERIAL=$(cat "$SERIAL_FILE")

# 创建临时的openssl配置文件用于签发
TMP_EXT=$(mktemp)
cat > "$TMP_EXT" << EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = $SAN_LIST
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF

openssl x509 -req -in "$SERVICE_CSR" -CA "$CA_CERT" -CAkey "$CA_KEY" \
    -set_serial "$SERIAL" -days "$VALID_DAYS" -sha256 \
    -extfile "$TMP_EXT" -out "$SERVICE_CRT"

rm -f "$TMP_EXT"
log_info "证书已签发，序列号: $SERIAL"

# 步骤4: 生成组合证书文件
log_info "正在生成组合证书文件"
cp "$SERVICE_CRT" "$SERVICE_PEM"
cat "$CA_CERT" > "$FULLCHAIN_PEM"
cat "$SERVICE_CRT" >> "$FULLCHAIN_PEM"
log_info "组合证书文件已生成"

# 步骤5: 更新序列号
NEXT_SERIAL=$((16#$SERIAL + 1))
printf "%X\n" "$NEXT_SERIAL" > "$SERIAL_FILE"

# 步骤6: 记录证书信息
log_info "正在记录证书信息"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
CERT_SUBJECT=$(openssl x509 -in "$SERVICE_CRT" -noout -subject | sed 's/subject= //')
CERT_SAN=$(openssl x509 -in "$SERVICE_CRT" -noout -ext subjectAltName 2>/dev/null || echo "N/A")

# 追加到日志文件
cat >> "$CERT_LOG" << EOF
=======================================
签发时间: $TIMESTAMP
服务名称: $SERVICE_NAME
序列号:   $SERIAL
有效期:   $VALID_DAYS 天
主题:     $CERT_SUBJECT
SAN:      $CERT_SAN
文件:
  私钥:   $SERVICE_KEY
  CSR:    $SERVICE_CSR
  证书:   $SERVICE_CRT
  全链:   $FULLCHAIN_PEM
=======================================

EOF

# 显示证书信息
log_info "证书签发完成！"
echo "========================================"
echo "证书信息"
echo "========================================"
openssl x509 -in "$SERVICE_CRT" -noout -subject -dates -serial -ext subjectAltName
echo "========================================"
echo "输出文件:"
echo "  私钥:   $SERVICE_KEY"
echo "  CSR:    $SERVICE_CSR"
echo "  证书:   $SERVICE_CRT"
echo "  全链:   $FULLCHAIN_PEM"
echo "  日志:   $CERT_LOG"
echo "========================================"

exit 0
