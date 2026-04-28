#!/bin/bash

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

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

必需选项:
    --ca-cert <路径>     CA证书路径
    --ca-key <路径>      CA密钥路径
    --service <名称>     服务名称 (用于文件名和默认CN，特殊字符会替换为下划线)
    --san <SAN列表>      Subject Alternative Names，多个SAN用逗号分隔
                         格式示例: DNS:test.example.com,IP:192.168.1.100
                         支持格式: DNS:xxx, IP:xxx, email:xxx, URI:xxx

可选选项:
    --output-dir <路径>   输出目录 (默认: ./certs)
    --key-size <大小>     密钥大小 (默认: 2048)
    --valid-days <天数>   证书有效期 (默认: 365)
    
证书主题自定义选项 (如不指定则不包含该字段):
    --country <代码>       国家代码 (如: CN, US)
    --state <名称>         州/省名称
    --locality <名称>      城市/地区名称
    --organization <名称>  组织名称
    --org-unit <名称>      组织单位名称
    --cn <名称>            Common Name (如不指定则使用--service的值)

其他选项:
    --batch               批量模式，无需交互确认
    --help                显示此帮助信息

示例:
    # 基本用法
    $0 --ca-cert ca.crt --ca-key ca.key --service my-service \
       --san "DNS:my-service.example.com,DNS:localhost,IP:127.0.0.1"

    # 自定义证书主题
    $0 --ca-cert ca.crt --ca-key ca.key --service my-service \
       --san "DNS:my-service.example.com" \
       --country CN --state Beijing --locality Beijing \
       --organization "My Company" --org-unit "IT Department" \
       --cn "my-service.internal"

    # 批量模式
    $0 --ca-cert ca.crt --ca-key ca.key --service my-service \
       --san "DNS:my-service.example.com" --batch
EOF
    exit 1
}

check_openssl() {
    if ! command -v openssl &> /dev/null; then
        log_error "未找到openssl命令，请先安装openssl"
        exit 1
    fi
}

validate_san_format() {
    local san_list="$1"
    
    if [[ -z "$san_list" ]]; then
        log_error "SAN列表不能为空"
        return 1
    fi

    local san_entries
    IFS=',' read -ra san_entries <<< "$san_list"

    for san in "${san_entries[@]}"; do
        san=$(echo "$san" | xargs)
        
        if [[ -z "$san" ]]; then
            continue
        fi

        if [[ ! "$san" =~ ^(DNS|IP|email|URI):.+$ ]]; then
            log_error "无效的SAN格式: '$san'"
            log_error "有效格式示例: DNS:example.com, IP:192.168.1.1, email:admin@example.com, URI:https://example.com"
            return 1
        fi
    done

    return 0
}

validate_ca_pair() {
    local ca_cert="$1"
    local ca_key="$2"

    log_info "正在验证CA证书和私钥是否配对..."

    local cert_modulus
    local key_modulus

    cert_modulus=$(openssl x509 -noout -modulus -in "$ca_cert" 2>/dev/null | openssl md5)
    if [[ $? -ne 0 ]]; then
        log_error "无法读取CA证书，请确认文件格式正确"
        exit 1
    fi

    key_modulus=$(openssl rsa -noout -modulus -in "$ca_key" 2>/dev/null | openssl md5)
    if [[ $? -ne 0 ]]; then
        log_error "无法读取CA密钥，请确认文件格式正确且未加密（或提供密码）"
        exit 1
    fi

    if [[ "$cert_modulus" != "$key_modulus" ]]; then
        log_error "CA证书和私钥不匹配！"
        exit 1
    fi

    log_info "CA证书和私钥配对验证通过"
}

prompt_confirmation() {
    while true; do
        read -p "请确认以上配置是否正确? (y/n) " -n 1 -r
        echo
        if [[ $REPLY =~ ^[Yy]$ ]]; then
            return 0
        elif [[ $REPLY =~ ^[Nn]$ ]]; then
            log_info "操作已取消"
            exit 0
        else
            log_warn "请输入 y 或 n"
        fi
    done
}

CA_CERT=""
CA_KEY=""
SERVICE_NAME=""
SAN_LIST=""
OUTPUT_DIR="./certs"
KEY_SIZE=2048
VALID_DAYS=365
BATCH_MODE=false

CERT_COUNTRY=""
CERT_STATE=""
CERT_LOCALITY=""
CERT_ORGANIZATION=""
CERT_ORG_UNIT=""
CERT_CN=""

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
        --country)
            CERT_COUNTRY="$2"
            shift 2
            ;;
        --state)
            CERT_STATE="$2"
            shift 2
            ;;
        --locality)
            CERT_LOCALITY="$2"
            shift 2
            ;;
        --organization)
            CERT_ORGANIZATION="$2"
            shift 2
            ;;
        --org-unit)
            CERT_ORG_UNIT="$2"
            shift 2
            ;;
        --cn)
            CERT_CN="$2"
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

check_openssl

if [[ -z "$CA_CERT" || -z "$CA_KEY" || -z "$SERVICE_NAME" || -z "$SAN_LIST" ]]; then
    log_error "缺少必需参数: --ca-cert, --ca-key, --service, --san 均为必需"
    show_usage
fi

if ! validate_san_format "$SAN_LIST"; then
    exit 1
fi

if [[ ! -f "$CA_CERT" ]]; then
    log_error "CA证书不存在: $CA_CERT"
    exit 1
fi

if [[ ! -f "$CA_KEY" ]]; then
    log_error "CA密钥不存在: $CA_KEY"
    exit 1
fi

validate_ca_pair "$CA_CERT" "$CA_KEY"

SAFE_SERVICE_NAME=$(echo "$SERVICE_NAME" | tr '/ ' '__')

if [[ -z "$CERT_CN" ]]; then
    CERT_CN="$SERVICE_NAME"
fi

mkdir -p "$OUTPUT_DIR"

SERVICE_KEY="$OUTPUT_DIR/${SAFE_SERVICE_NAME}.key"
SERVICE_CSR="$OUTPUT_DIR/${SAFE_SERVICE_NAME}.csr"
SERVICE_CRT="$OUTPUT_DIR/${SAFE_SERVICE_NAME}.crt"
SERVICE_PEM="$OUTPUT_DIR/${SAFE_SERVICE_NAME}.pem"
FULLCHAIN_PEM="$OUTPUT_DIR/${SAFE_SERVICE_NAME}-fullchain.pem"
SERIAL_FILE="$OUTPUT_DIR/.serial"
CERT_LOG="$OUTPUT_DIR/certificates.log"

if [[ ! -f "$SERIAL_FILE" ]]; then
    echo "1000" > "$SERIAL_FILE"
fi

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
echo "----------------------------------------"
echo "证书主题:"
if [[ -n "$CERT_COUNTRY" ]]; then
    echo "  国家 (C):    $CERT_COUNTRY"
else
    echo "  国家 (C):    (未指定)"
fi
if [[ -n "$CERT_STATE" ]]; then
    echo "  州/省 (ST):  $CERT_STATE"
else
    echo "  州/省 (ST):  (未指定)"
fi
if [[ -n "$CERT_LOCALITY" ]]; then
    echo "  城市 (L):    $CERT_LOCALITY"
else
    echo "  城市 (L):    (未指定)"
fi
if [[ -n "$CERT_ORGANIZATION" ]]; then
    echo "  组织 (O):    $CERT_ORGANIZATION"
else
    echo "  组织 (O):    (未指定)"
fi
if [[ -n "$CERT_ORG_UNIT" ]]; then
    echo "  单位 (OU):   $CERT_ORG_UNIT"
else
    echo "  单位 (OU):   (未指定)"
fi
echo "  通用名 (CN): $CERT_CN"
echo "========================================"

if [[ "$BATCH_MODE" == "false" ]]; then
    prompt_confirmation
fi

log_info "正在生成私钥: $SERVICE_KEY"
openssl genrsa -out "$SERVICE_KEY" "$KEY_SIZE"
chmod 600 "$SERVICE_KEY"
log_info "私钥已生成"

log_info "正在生成CSR: $SERVICE_CSR"

TMP_CNF=$(mktemp)

cat > "$TMP_CNF" << EOF
[req]
default_bits = $KEY_SIZE
prompt = no
default_md = sha256
distinguished_name = dn
req_extensions = req_ext

[dn]
EOF

if [[ -n "$CERT_COUNTRY" ]]; then
    echo "C = $CERT_COUNTRY" >> "$TMP_CNF"
fi
if [[ -n "$CERT_STATE" ]]; then
    echo "ST = $CERT_STATE" >> "$TMP_CNF"
fi
if [[ -n "$CERT_LOCALITY" ]]; then
    echo "L = $CERT_LOCALITY" >> "$TMP_CNF"
fi
if [[ -n "$CERT_ORGANIZATION" ]]; then
    echo "O = $CERT_ORGANIZATION" >> "$TMP_CNF"
fi
if [[ -n "$CERT_ORG_UNIT" ]]; then
    echo "OU = $CERT_ORG_UNIT" >> "$TMP_CNF"
fi
echo "CN = $CERT_CN" >> "$TMP_CNF"

cat >> "$TMP_CNF" << EOF

[req_ext]
subjectAltName = $SAN_LIST
EOF

openssl req -new -key "$SERVICE_KEY" -out "$SERVICE_CSR" -config "$TMP_CNF"
rm -f "$TMP_CNF"
log_info "CSR已生成"

log_info "正在签发证书: $SERVICE_CRT"

SERIAL=$(cat "$SERIAL_FILE")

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

log_info "正在生成组合证书文件"
cp "$SERVICE_CRT" "$SERVICE_PEM"
cat "$CA_CERT" > "$FULLCHAIN_PEM"
cat "$SERVICE_CRT" >> "$FULLCHAIN_PEM"
log_info "组合证书文件已生成"

NEXT_SERIAL=$((SERIAL + 1))
echo "$NEXT_SERIAL" > "$SERIAL_FILE"

log_info "正在记录证书信息"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
CERT_SUBJECT=$(openssl x509 -in "$SERVICE_CRT" -noout -subject | sed 's/subject= //')
CERT_SAN=$(openssl x509 -in "$SERVICE_CRT" -noout -ext subjectAltName 2>/dev/null || echo "N/A")
CERT_SERIAL_DEC=$((16#$(openssl x509 -in "$SERVICE_CRT" -noout -serial | sed 's/serial=//')))

cat >> "$CERT_LOG" << EOF
=======================================
签发时间: $TIMESTAMP
服务名称: $SERVICE_NAME
序列号:   $CERT_SERIAL_DEC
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

log_info "证书签发完成！"
echo "========================================"
echo "证书信息"
echo "========================================"
echo "subject: $CERT_SUBJECT"
openssl x509 -in "$SERVICE_CRT" -noout -dates
echo "serial (十进制): $CERT_SERIAL_DEC"
openssl x509 -in "$SERVICE_CRT" -noout -ext subjectAltName
echo "========================================"
echo "输出文件:"
echo "  私钥:   $SERVICE_KEY"
echo "  CSR:    $SERVICE_CSR"
echo "  证书:   $SERVICE_CRT"
echo "  全链:   $FULLCHAIN_PEM"
echo "  日志:   $CERT_LOG"
echo "========================================"

exit 0
