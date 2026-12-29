# 短信平台管理端与用户端

Flask 短信运营平台，提供主体接入、码号、签名模板、任务审核、发送、退订、监管台账和日志查询。管理端与用户端通过不同进程运行，共享数据库。

## 本地启动

需要 Python 3.10+（建议 Linux 部署）。在项目根目录执行：

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export WOLIAN_DB="$PWD/local.sqlite"
export WOLIAN_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export WOLIAN_ADMIN_USERNAME='XXXX'
export WOLIAN_USER_USERNAME='XXXX2'
export WOLIAN_ADMIN_PASSWORD='XXXX'
export WOLIAN_USER_PASSWORD='XXXX'
WOLIAN_ROLE=admin gunicorn --bind 127.0.0.1:18350 app:app
```

另开终端激活同一虚拟环境并设置相同环境变量，执行 `WOLIAN_ROLE=user gunicorn --bind 127.0.0.1:18351 app:app`。浏览器访问对应端口。XXXX 和 XXXX2 仅为占位符，须替换为不同账号及强密码；初始化变量仅在首次创建数据库时读取。

## 生产部署

创建独立 MySQL/MariaDB 数据库与最小权限账号，将连接信息写入仅服务账号可读的客户端配置文件。设置 `WOLIAN_DB_DRIVER=mysql`、`WOLIAN_MYSQL_CNF` 指向该文件，并为两端配置同一随机 `WOLIAN_SECRET`。初始化所需账号密码通过环境变量提供。配置文件及密钥不得提交到 Git。

参考 `deploy/wolian-admin.service`、`deploy/wolian-user.service` 和 `deploy/wolian.conf`。按实际安装目录、Python 环境、域名及权限调整服务文件。使用 systemd 启动服务，Nginx 反向代理并配置 TLS。生产发送需要另行配置通道、回执密钥和发送队列定时器。协议与边界见 `SMS_WORKFLOW.md`。

## 测试

`python3 -m unittest discover -p 'test_sms_workflow.py'` 使用隔离数据库与模拟通道，不应连接生产环境。上线前备份数据库、验证权限隔离及回执链路。
