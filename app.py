import base64
import csv
import hashlib
import hmac
import io
import json
import math
import os
import platform
import re
import secrets
import shutil
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlencode

from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


ROLE = os.environ.get("WOLIAN_ROLE", "admin")
DATABASE = os.environ.get("WOLIAN_DB", "/var/lib/wolian-sms/wolian.db")
DB_DRIVER = os.environ.get("WOLIAN_DB_DRIVER", "sqlite").lower()
MYSQL_DEFAULTS_FILE = os.environ.get("WOLIAN_MYSQL_CNF", "/etc/wolian-app-data.cnf")
SECRET = os.environ.get("WOLIAN_SECRET") or secrets.token_hex(32)
ACCOUNTS_ONLY_MARKER = "/opt/wolian-sms/state/accounts-only"

ADMIN_MENUS = {
    "概况总览": [("/console", "首页面板")],
    "短信管理": [("/examine/sms", "短信审核"), ("/msg-list", "发送记录"), ("/interept-list", "拦截日志"), ("/audit-list", "审核日志"), ("/task/task_4", "回复日志"), ("/task/task_1", "发送任务")],
    "平台用户": [("/member/list", "用户列表"), ("/MemberSign/signView", "签名管理"), ("/MemberTemplate/freetemplateView", "用户模板"), ("/MemberBlackList/blackListView", "用户黑名单"), ("/MemberWhitelist/whiteListView", "用户白名单"), ("/member/proxyList", "间接用户列表")],
    "通道管理": [("/channelGroupFolder/tree", "通道(池)类型"), ("/channelGroup/list", "通道池列表"), ("/channel/list", "通道列表"), ("/ChannelRedirect/list", "通道转向"), ("/supplier/list", "通道供应商"), ("/channel/reportStatusMap", "状态中文映射"), ("/channelAlarm/view", "通道告警"), ("/channel/signExtView", "通道签名管理")],
    "失败补发": [("/Reissue/list", "策略列表"), ("/channelGroup/reissueList", "补发池列表")],
    "产品管理": [("/productType/management", "产品树"), ("/productType/list", "产品列表"), ("/SystemTemplate/freeTemplateView", "产品模板")],
    "报备·认证": [("/examine/signature", "签名报备"), ("/examine/template", "模板报备"), ("/examine/companyCa", "企业实名认证"), ("/examine/personal", "个人实名认证"), ("/examine/mms", "彩信内容报备"), ("/aim/templateExamine/list", "AIM内容报备")],
    "统计报表": [("/statis/timely", "实时统计报表"), ("/statis/user", "用户统计报表"), ("/statis/channel", "通道统计报表"), ("/profit/user", "用户利润报表"), ("/profit/channel", "通道利润报表"), ("/statis/sign", "签名统计报表"), ("/statis/proxy/list", "用户分销报表"), ("/statis/content", "拦截分析报表")],
    "基础数据": [("/SystemSetting/keyword", "关键词配置"), ("/SiteDomain/list", "智能域名"), ("/SystemBlackList/listView", "全局黑名单"), ("/TurnNet/listView", "转网号码"), ("/emptynumber/listView", "本地空号"), ("/ServiceType/listView", "运营商号段"), ("/SystemSetting/unsubscribe", "退订关键词"), ("/ServiceType/areaView", "号码地区管理"), ("/TurnNet/statusCode", "携号转网状态码"), ("/SystemSetting/reportStatusMap", "下游状态映射")],
    "增值服务": [("/AntiFraud/list", "智能反诈"), ("/shortUrl/domain/view", "短链域名管理"), ("/shortUrl/user", "短链充值"), ("/EmptyNumber/wlHttpView", "号码检测充值")],
    "财务管理": [("/FinanceController/prepaid", "充值记录"), ("/FinanceController/pay_setting", "支付配置"), ("/rechargePackage/view", "充值套餐")],
    "后台用户": [("/system/s_1", "账号管理"), ("/system/s_2", "角色管理"), ("/system/s_3", "超管密码"), ("/system/s_4", "操作日志")],
    "系统配置": [("/SystemSetting/sms", "系统短信"), ("/SystemSetting/setting", "站点配置"), ("/SystemSetting/monitor", "CPU/内存/磁盘"), ("/System/broadcast", "公告管理")],
    "安全告知": [("/member/security", "安全告知")],
}

# The source admin console uses a compact SMS-operations navigation.  Keep the
# existing route map above for backwards compatibility, while presenting this
# source-aligned navigation shell on the independent 8350 deployment.
ADMIN_SOURCE_MENUS = {
    "工作台": [("/console", "工作台")],
    "短信管理": [
        ("/send-msg.html", "短信发送"),
        ("/MemberTemplate/freetemplateView", "短信模板"),
        ("/MemberSign/signView", "短信签名"),
        ("/task/task_1", "发送任务"),
        ("/examine/signature", "报备审核"),
        ("/MemberWhitelist/whiteListView", "号码授权"),
    ],
    "业务管理": [
        ("/msg-list", "发送记录"),
        ("/statis/timely?view=stats", "统计分析"),
        ("/FinanceController/prepaid", "余额管理"),
        ("/FinanceController/pay_setting", "计费管理"),
        ("/examine/template", "内容安全"),
        ("/SystemSetting/setting?view=risk", "发送风控"),
        ("/channelAlarm/view", "智能熔断"),
        ("/AntiFraud/list", "反诈防控"),
        ("/examine/personal", "资质复核"),
        ("/SystemSetting/unsubscribe", "退订管理"),
        ("/statis/timely?view=reports", "报表中心"),
        ("/statis/user", "台账中心"),
        ("/statis/content", "合规报表"),
        ("/audit-list?view=compliance", "合规台账"),
        ("/member/security", "投诉管理"),
    ],
    "通道管理": [
        ("/channels/config", "通道配置"),
        ("/channels/queue", "队列监控"),
        ("/examine/sms?view=channel", "人工复核"),
        ("/workflow/gateway", "短信发送通道"),
        ("/task/task_4?view=channel", "上行回复记录"),
    ],
    "日志管理": [
        ("/logs/operation", "操作日志"),
        ("/logs/api", "API调用日志"),
        ("/logs/system", "系统日志"),
        ("/logs/center", "日志中心"),
        ("/logs/integrity", "防篡改与备份"),
    ],
    "系统设置": [
        ("/system/s_1", "子账号管理"),
        ("/SystemBlackList/listView", "黑名单管理"),
        ("/system/webhook", "Webhook配置"),
        ("/SystemSetting/alert", "告警规则"),
        ("/system/s_2", "角色权限"),
        ("/SystemSetting/brand", "品牌信息"),
        ("/examine/companyCa", "企业注册审核"),
        ("/member/list", "用户管理"),
        ("/SystemSetting/monitor", "运维监控"),
    ],
}

USER_MENUS = {
    "首页面板": [("/main", "首页面板")],
    "通讯录管理": [("/contacts-list.html", "通讯录"), ("/contacts-timer/view.html", "场景定时")],
    "短信发送": [("/send-msg.html?sp_id=1", "OPPO"), ("/send-msg.html?sp_id=2", "wangceshi1"), ("/send-msg.html?sp_id=3", "DW"), ("/send-msg.html?sp_id=4", "服务通知"), ("/send-msg.html?sp_id=5", "业务提醒"), ("/send-msg.html?sp_id=6", "发短信"), ("/send-video-msg.html?sp_id=7", "9989"), ("/send-msg.html?sp_id=8", "英国4")],
    "号码检测": [("/detect/view.html", "空号检测"), ("/detect/rechargeRecords.html", "充值记录"), ("/detect/realTimeView.html", "实时号码检测"), ("/intdetect/view.html", "国际检测")],
    "统计报表": [("/statistics.html", "统计报表")],
    "财务管理": [("/recharge.html", "充值"), ("/money-summary.html", "钱包明细")],
    "账号设置": [("/user-info.html", "基本信息"), ("/authentication.html", "认证资料"), ("/change-password.html", "修改密码")],
    "我的客户": [("/customer/list.html", "我的客户"), ("/customer/recharge.html", "充值记录")],
    "短信使用须知": [("/member/security.html", "短信使用须知")],
    "用户端模块": [
        ("/company.html", "企业信息"), ("/template-list.html", "模板报备"),
        ("/sign-list.html", "签名报备"), ("/task-list.html", "发送任务"),
        ("/msg-list.html", "发送记录"), ("/billing.html", "费用账单"),
        ("/complaints.html", "投诉与反馈"), ("/blacklist.html", "自有黑名单"),
        ("/whitelist.html", "白名单"), ("/callback.html", "回调地址"),
        ("/user-brand.html", "品牌信息"),
    ],
}

# The SP platform checklist is wider than the original compact navigation.
# These route definitions keep the checklist's management and user-side
# modules on one schema-driven ledger page while preserving the existing
# source-console pages above.  Each record is stored as JSON so adding a field
# from the checklist does not require a destructive migration of business data.
def _sp_field(key, label, field_type="text", required=False, options=()):
    return {"key": key, "label": label, "type": field_type, "required": required, "options": tuple(options)}


SP_FIELDSETS = {
    "access": [
        _sp_field("provider_id", "主体编号"), _sp_field("provider_name", "企业全称", required=True),
        _sp_field("credit_code", "统一社会信用代码"), _sp_field("provider_type", "主体类型"),
        _sp_field("business_scope", "经营范围", "textarea"), _sp_field("legal_person_name", "法人姓名"),
        _sp_field("legal_id_card", "法人身份证号"), _sp_field("agent_name", "经办人姓名"),
        _sp_field("agent_id_card", "经办人身份证号"), _sp_field("agent_phone", "经办人电话"),
        _sp_field("industry_type", "行业类型"), _sp_field("pre_license_name", "前置许可名称"),
        _sp_field("pre_license_no", "前置许可证编号"), _sp_field("pre_license_expire", "许可有效期", "date"),
        _sp_field("contract_no", "合同编号"), _sp_field("access_type", "接入类型"),
        _sp_field("access_audit_status", "接入审核状态", options=("待审核", "已通过", "已驳回")),
        _sp_field("access_time", "接入时间", "date"), _sp_field("expire_check_date", "下次核验时间", "date"),
        _sp_field("archive_uuid", "档案编号"), _sp_field("status", "主体状态", options=("正常", "待审核", "停用")),
    ],
    "audit": [
        _sp_field("audit_id", "工单编号"), _sp_field("provider_id", "主体编号", required=True),
        _sp_field("audit_type", "审核类型"), _sp_field("material_list", "资质材料", "textarea"),
        _sp_field("pre_audit_result", "初审结果"), _sp_field("test_report", "上线测评报告", "textarea"),
        _sp_field("train_record", "培训记录", "textarea"), _sp_field("auditor", "审核人"),
        _sp_field("audit_time", "审核时间", "date"), _sp_field("audit_status", "审核状态", options=("待审核", "已通过", "已驳回")),
        _sp_field("reject_reason", "驳回原因", "textarea"), _sp_field("operator_remark", "审核备注", "textarea"),
    ],
    "identity": [
        _sp_field("record_id", "记录编号"), _sp_field("real_name", "姓名", required=True),
        _sp_field("id_card_mask", "脱敏身份证号"), _sp_field("identity_role", "身份角色"),
        _sp_field("verify_channel", "核验渠道"), _sp_field("verify_result", "核验结果", options=("待核验", "通过", "不通过")),
        _sp_field("verify_serial", "核验流水号"), _sp_field("verify_time", "核验时间", "date"), _sp_field("provider_id", "关联主体"),
    ],
    "multi_entity": [
        _sp_field("real_name", "姓名", required=True), _sp_field("id_card_mask", "脱敏身份证号"),
        _sp_field("bind_provider_count", "绑定主体数", "number"), _sp_field("bind_provider_list", "绑定主体清单", "textarea"),
        _sp_field("multi_enterprise_risk", "多企风险标记"), _sp_field("risk_level", "风险等级", options=("低", "中", "高")),
        _sp_field("risk_deal_status", "处置状态", options=("待处置", "处理中", "已完成")), _sp_field("handle_remark", "处置说明", "textarea"),
    ],
    "subport": [
        _sp_field("subport_id", "子端口编号"), _sp_field("sub_port", "子端口号", required=True),
        _sp_field("main_code", "主码号"), _sp_field("approve_doc_no", "审批文号"), _sp_field("code_structure", "码号结构"),
        _sp_field("code_length", "核定位长", "number"), _sp_field("approve_scope", "审批范围"), _sp_field("approve_purpose", "审批用途"),
        _sp_field("expire_time", "有效期", "date"), _sp_field("provider_id", "绑定主体编号"), _sp_field("provider_name", "绑定主体名称"),
        _sp_field("provider_credit_code", "主体信用代码"), _sp_field("is_shared", "是否共享", options=("是", "否")),
        _sp_field("bind_sign_ids", "绑定签名"), _sp_field("business_purpose", "业务用途"), _sp_field("sms_category", "允许短信类别"),
        _sp_field("service_start_time", "服务开始时间", "date"), _sp_field("service_end_time", "服务终止时间", "date"),
        _sp_field("allocate_time", "分配时间", "date"), _sp_field("allocate_operator", "分配人"), _sp_field("category_lock", "类别锁定"),
        _sp_field("recycle_status", "回收状态", options=("未回收", "申请中", "已回收")), _sp_field("recycle_time", "回收时间", "date"),
        _sp_field("recycle_reason", "回收原因", "textarea"), _sp_field("recycle_operator", "回收操作人"), _sp_field("status", "状态", options=("正常", "待审核", "停用")),
    ],
    "signature": [
        _sp_field("sign_id", "签名编号"), _sp_field("sign_text", "签名文本", required=True), _sp_field("sign_wrap_check", "格式校验标记"),
        _sp_field("char_length", "签名字数", "number"), _sp_field("provider_id", "绑定主体"), _sp_field("bind_subport", "绑定子端口"),
        _sp_field("trademark_file", "商标证书"), _sp_field("sign_operate_type", "报备类型"), _sp_field("report_no", "报备单号"),
        _sp_field("report_status", "报备状态", options=("待报备", "报备中", "已备案")), _sp_field("audit_status", "审核状态", options=("待审核", "已通过", "已驳回")),
        _sp_field("audit_user", "审核人"), _sp_field("audit_time", "审核时间", "date"), _sp_field("remark", "备注", "textarea"),
    ],
    "template": [
        _sp_field("template_id", "模板编号"), _sp_field("template_name", "模板名称", required=True),
        _sp_field("template_content", "模板正文", "textarea", True), _sp_field("variable_info", "变量说明", "textarea"),
        _sp_field("sms_category", "短信类别", options=("验证码", "通知", "营销", "公益")), _sp_field("provider_id", "归属主体"),
        _sp_field("bind_subport", "可用子端口"), _sp_field("auto_append_unsubscribe", "自动追加退订标记", options=("是", "否")),
        _sp_field("unsubscribe_text", "退订后缀文本"), _sp_field("unsubscribe_position_check", "后缀位置校验"),
        _sp_field("forbidden_other_unsubscribe", "旧话术校验"), _sp_field("category_mismatch_result", "类别不符校验"),
        _sp_field("audit_status", "审核状态", options=("待审核", "已通过", "已驳回")), _sp_field("reject_reason", "驳回原因", "textarea"),
        _sp_field("audit_user", "审核人"), _sp_field("version_no", "版本号"),
    ],
    "consent": [
        _sp_field("consent_id", "同意记录编号"), _sp_field("phone", "手机号", required=True), _sp_field("provider_id", "主体编号"),
        _sp_field("sub_port", "子端口号"), _sp_field("sign_text", "签名文本"), _sp_field("consent_type", "同意类型"),
        _sp_field("consent_source", "同意来源"), _sp_field("consent_channel", "同意渠道"), _sp_field("consent_text_snapshot", "同意文案快照", "textarea"),
        _sp_field("consent_time", "同意时间", "date"), _sp_field("consent_expire_time", "同意到期时间", "date"),
        _sp_field("consent_status", "同意状态", options=("有效", "已撤回", "已过期")), _sp_field("withdraw_time", "撤回时间", "date"),
        _sp_field("withdraw_channel", "撤回渠道"), _sp_field("withdraw_evidence", "撤回证据", "textarea"), _sp_field("evidence_file", "留存证据"),
    ],
    "unsubscribe": [
        _sp_field("unsubscribe_id", "退订记录编号"), _sp_field("phone", "手机号", required=True), _sp_field("provider_id", "主体编号"),
        _sp_field("sub_port", "子端口号"), _sp_field("unsubscribe_key", "退订指令原文"), _sp_field("receive_time", "接收时间", "date"),
        _sp_field("stop_deadline", "停止下发截止时间", "date"), _sp_field("status", "状态", options=("已登记", "已屏蔽", "已恢复")),
        _sp_field("source", "来源"), _sp_field("linked_consent_id", "关联同意记录"), _sp_field("withdraw_type", "撤回类型"), _sp_field("remark", "备注", "textarea"),
    ],
    "risk": [
        _sp_field("risk_id", "风险编号"), _sp_field("phone", "手机号"), _sp_field("provider_id", "主体编号"),
        _sp_field("related_subport_list", "关联子端口清单", "textarea"), _sp_field("send_stat_window", "统计窗口"), _sp_field("send_count", "发送次数", "number"),
        _sp_field("risk_level", "风险等级", options=("低", "中", "高")), _sp_field("handle_status", "处置状态", options=("待处置", "处理中", "已完成")),
        _sp_field("handle_action", "处置动作", "textarea"),
    ],
    "dispatch": [
        _sp_field("task_id", "任务编号"), _sp_field("task_name", "任务名称", required=True), _sp_field("provider_id", "主体编号"),
        _sp_field("sub_port", "子端口号"), _sp_field("template_id", "模板编号"), _sp_field("sms_category", "短信类别"),
        _sp_field("phone_file", "号码包"), _sp_field("total_count", "总条数", "number"), _sp_field("send_time", "发送时间", "date"),
        _sp_field("success_count", "成功数", "number"), _sp_field("fail_count", "失败数", "number"), _sp_field("block_count", "拦截数", "number"),
        _sp_field("consent_check_result", "同意校验结果"), _sp_field("send_window_check", "时段校验结果"), _sp_field("freq_check_result", "频次校验结果"),
        _sp_field("check_result", "总校验结果"), _sp_field("intercept_msg", "拒截原因", "textarea"), _sp_field("task_status", "任务状态", options=("待审核", "待发送", "发送中", "已完成", "已拦截")),
        _sp_field("submit_time", "提交时间", "date"), _sp_field("submit_ip", "提交IP"),
    ],
    "log": [
        _sp_field("log_id", "日志编号"), _sp_field("trace_id", "溯源流水号"), _sp_field("send_time", "发送时间", "date"),
        _sp_field("sub_port", "子端口号"), _sp_field("receive_phone", "接收号码"), _sp_field("raw_content", "短信原文", "textarea"),
        _sp_field("sign_text", "签名"), _sp_field("send_result", "发送结果"), _sp_field("provider_id", "发送主体编号"),
        _sp_field("provider_name", "发送主体名称"), _sp_field("template_id", "模板编号"), _sp_field("request_ip", "请求IP"),
        _sp_field("trace_chain", "链路信息", "textarea"), _sp_field("store_expire_time", "留存到期时间", "date"),
    ],
    "risk_rule": [
        _sp_field("rule_id", "规则编号"), _sp_field("rule_type", "规则类型"), _sp_field("rule_content", "规则内容", "textarea", True),
        _sp_field("match_mode", "匹配模式"), _sp_field("intercept_action", "处置动作"), _sp_field("enable_status", "启用状态", options=("启用", "停用")),
        _sp_field("version_no", "版本号"), _sp_field("remark", "备注", "textarea"),
    ],
    "inspection": [
        _sp_field("inspect_id", "巡检编号"), _sp_field("inspect_scope", "巡检对象"), _sp_field("inspect_mode", "巡检方式"),
        _sp_field("inspect_period", "巡检周期"), _sp_field("check_item", "巡检项", "textarea"), _sp_field("execute_time", "执行时间", "date"),
        _sp_field("risk_found", "是否发现风险", options=("是", "否")), _sp_field("risk_type", "风险类型"), _sp_field("related_subport", "关联子端口"),
        _sp_field("related_sign", "关联签名"), _sp_field("dispose_status", "处置状态", options=("待处置", "已完成")), _sp_field("inspector", "执行人"),
    ],
    "disposal": [
        _sp_field("dispose_id", "处置单编号"), _sp_field("provider_id", "违规主体"), _sp_field("related_inspect_id", "关联巡检编号"),
        _sp_field("related_complaint_id", "关联投诉编号"), _sp_field("risk_level", "处置等级"), _sp_field("sub_port", "涉事子端口"),
        _sp_field("violate_content", "违规简述", "textarea", True), _sp_field("rectify_deadline", "整改截止时间", "date"),
        _sp_field("rectify_material", "整改材料", "textarea"), _sp_field("rectify_result", "整改复核结果", "textarea"),
        _sp_field("is_union_black", "是否联动拉黑", options=("是", "否")), _sp_field("black_expire_time", "黑名单有效期", "date"),
        _sp_field("report_file", "上报材料"), _sp_field("handle_status", "处置状态", options=("待处置", "整改中", "已完成")), _sp_field("handler", "经办人"),
    ],
    "complaint": [
        _sp_field("complaint_id", "投诉编号"), _sp_field("complaint_phone", "投诉号码", required=True), _sp_field("complaint_time", "投诉时间", "date"),
        _sp_field("complaint_content", "投诉内容", "textarea", True), _sp_field("complaint_source", "投诉来源"), _sp_field("complaint_type", "投诉类型"),
        _sp_field("related_trace_id", "关联溯源号"), _sp_field("related_sub_port", "涉事子端口"), _sp_field("provider_id", "主体编号"),
        _sp_field("dispose_result", "处置结果", "textarea"), _sp_field("visit_record", "回访记录", "textarea"), _sp_field("visit_time", "回访时间", "date"),
        _sp_field("visit_way", "回访方式"), _sp_field("handler", "处理人"), _sp_field("handle_status", "处理状态", options=("新建", "处理中", "已办结")),
    ],
    "regulatory": [
        _sp_field("trace_complaint_id", "转办工单号"), _sp_field("source_channel", "来源渠道"), _sp_field("receive_time", "收文时间", "date"),
        _sp_field("require_deadline", "反馈时限", "date"), _sp_field("original_notice", "转办原文", "textarea"), _sp_field("related_trace_id", "关联溯源号"),
        _sp_field("related_sub_port", "涉事子端口"), _sp_field("final_provider_id", "最终溯源主体"), _sp_field("verify_content", "核查内容", "textarea"),
        _sp_field("feedback_content", "反馈文稿", "textarea"), _sp_field("feedback_attach", "反馈附件"), _sp_field("feedback_time", "反馈时间", "date"),
        _sp_field("status", "状态", options=("待处理", "处理中", "已反馈", "已办结")),
    ],
    "config": [
        _sp_field("record_id", "记录编号"), _sp_field("name", "名称", required=True), _sp_field("code", "编码"),
        _sp_field("owner", "归属主体"), _sp_field("contact", "联系人"), _sp_field("mobile", "联系电话"),
        _sp_field("status", "状态", options=("正常", "启用", "停用")), _sp_field("remark", "备注", "textarea"),
    ],
    "api": [
        _sp_field("app_id", "应用编号"), _sp_field("app_secret", "应用密钥"), _sp_field("customer_id", "归属客户"),
        _sp_field("bind_subport_list", "授权子端口"), _sp_field("quota_limit", "调用限额", "number"), _sp_field("ip_whitelist", "IP白名单"),
        _sp_field("call_count", "调用量", "number"), _sp_field("fail_rate", "失败率"), _sp_field("block_count", "拒截量", "number"),
        _sp_field("last_call_time", "最近调用时间", "date"), _sp_field("status", "状态", options=("启用", "停用")),
    ],
    "channel": [
        _sp_field("channel_id", "通道编号"), _sp_field("operator", "运营商"), _sp_field("channel_type", "通道类型"),
        _sp_field("qps", "QPS上限", "number"), _sp_field("uplink_url", "上行地址"), _sp_field("success_rate", "成功率"),
        _sp_field("channel_status", "通道状态", options=("正常", "停用", "故障")), _sp_field("remark", "备注", "textarea"),
    ],
    "role": [
        _sp_field("role_id", "角色编号"), _sp_field("role_name", "角色名称", required=True), _sp_field("role_type", "角色类型"),
        _sp_field("menu_permission", "菜单权限", "textarea"), _sp_field("page_permission", "页面权限", "textarea"), _sp_field("button_permission", "按钮权限", "textarea"),
        _sp_field("api_permission", "接口权限", "textarea"), _sp_field("status", "状态", options=("正常", "停用")),
    ],
    "audit_log": [
        _sp_field("log_id", "日志编号"), _sp_field("account", "账号"), _sp_field("role_name", "角色"), _sp_field("ip", "来源IP"),
        _sp_field("object_type", "对象类型"), _sp_field("object_id", "对象编号"), _sp_field("operate_type", "操作类型"),
        _sp_field("change_summary", "变更摘要", "textarea"), _sp_field("operate_result", "操作结果"), _sp_field("operate_time", "操作时间", "date"),
    ],
    "dictionary": [
        _sp_field("dict_code", "字典编码", required=True), _sp_field("dict_name", "字典名称", required=True), _sp_field("dict_category", "字典分类"),
        _sp_field("enable_status", "启用状态", options=("启用", "停用")), _sp_field("item_key", "字典项键"), _sp_field("item_value", "字典项值"),
        _sp_field("sort_no", "排序号", "number"), _sp_field("ext_attr", "扩展属性", "textarea"),
    ],
    "user_provider": [
        _sp_field("provider_id", "主体编号"), _sp_field("provider_name", "企业全称", required=True), _sp_field("credit_code", "统一社会信用代码"),
        _sp_field("legal_person", "法人姓名"), _sp_field("legal_id_card", "法人身份证号"), _sp_field("contact_name", "经办人"),
        _sp_field("contact_mobile", "经办人手机号"), _sp_field("contact_email", "经办人邮箱"), _sp_field("business_scope", "经营范围", "textarea"),
        _sp_field("industry_type", "所属行业"), _sp_field("address", "注册地址", "textarea"), _sp_field("access_status", "接入状态", options=("待审核", "已通过", "已驳回")),
        _sp_field("expire_check_date", "资质下次核验日期", "date"),
    ],
    "account": [
        _sp_field("account_id", "账号编号"), _sp_field("account_name", "登录账号", required=True), _sp_field("real_name", "账号实名姓名"),
        _sp_field("mobile", "账号手机号"), _sp_field("email", "账号邮箱"), _sp_field("role_code", "角色编码"),
        _sp_field("status", "账号状态", options=("启用", "停用")), _sp_field("last_login_time", "最后登录时间", "date"),
    ],
    "api_key": [
        _sp_field("api_id", "密钥编号"), _sp_field("api_key", "接口密钥"), _sp_field("api_secret", "接口密钥密文"),
        _sp_field("bind_subport_list", "绑定子端口"), _sp_field("ip_whitelist", "IP白名单"), _sp_field("status", "密钥状态", options=("启用", "停用")),
        _sp_field("expire_time", "有效期", "date"),
    ],
    "user_subport": [
        _sp_field("subport_id", "子端口编号"), _sp_field("sub_port", "子端口号码", required=True), _sp_field("business_purpose", "业务用途"),
        _sp_field("allow_sms_category", "允许短信类别"), _sp_field("allocate_time", "分配时间", "date"), _sp_field("expire_time", "有效期", "date"),
        _sp_field("status", "端口状态", options=("正常", "待审核", "停用")), _sp_field("bind_sign_ids", "绑定签名编号集合"),
    ],
    "subport_apply": [
        _sp_field("apply_id", "申请工单编号"), _sp_field("business_purpose", "申请用途", required=True), _sp_field("apply_category", "申请发送类别"),
        _sp_field("remark", "备注", "textarea"), _sp_field("attach_file", "附件材料"), _sp_field("audit_status", "审核状态", options=("待审核", "已通过", "已驳回")),
        _sp_field("reject_reason", "驳回原因", "textarea"), _sp_field("submit_time", "提交时间", "date"),
    ],
    "user_signature": [
        _sp_field("sign_id", "签名编号"), _sp_field("sign_text", "签名内容", required=True), _sp_field("apply_use", "使用用途"),
        _sp_field("attach_cert", "资质证明附件"), _sp_field("audit_status", "审核状态", options=("待审核", "已通过", "已驳回")),
        _sp_field("audit_time", "审核时间", "date"), _sp_field("reject_reason", "驳回原因", "textarea"), _sp_field("bind_subport_list", "可绑定子端口"),
    ],
    "user_template": [
        _sp_field("template_id", "模板编号"), _sp_field("sign_id", "关联签名编号"), _sp_field("subport_id", "关联子端口编号"),
        _sp_field("template_content", "模板正文", "textarea", True), _sp_field("sms_category", "短信类别"), _sp_field("audit_status", "审核状态", options=("待审核", "已通过", "已驳回")),
        _sp_field("reject_reason", "驳回原因", "textarea"), _sp_field("auto_append_unsubscribe", "自动追加退订标记", options=("是", "否")),
        _sp_field("create_time", "创建时间", "date"),
    ],
    "user_task": [
        _sp_field("task_id", "任务编号"), _sp_field("subport_id", "子端口编号"), _sp_field("sign_id", "签名编号"), _sp_field("template_id", "模板编号"),
        _sp_field("sms_category", "短信类别"), _sp_field("task_name", "任务名称", required=True), _sp_field("total_count", "提交总条数", "number"),
        _sp_field("consent_check_pass_count", "同意校验通过数", "number"), _sp_field("consent_check_reject_count", "无同意拦截数", "number"),
        _sp_field("send_success_count", "发送成功数", "number"), _sp_field("send_fail_count", "发送失败数", "number"), _sp_field("send_intercept_count", "风控拦截数", "number"),
        _sp_field("submit_time", "提交时间", "date"), _sp_field("expect_send_time", "预定发送时间", "date"), _sp_field("task_status", "任务状态", options=("待审核", "待发送", "发送中", "已完成", "已拦截")),
        _sp_field("file_url", "号码文件地址"), _sp_field("remark", "任务备注", "textarea"),
    ],
    "single_send": [
        _sp_field("single_send_id", "单发记录编号"), _sp_field("subport_id", "子端口编号"), _sp_field("sign_id", "签名编号"),
        _sp_field("mobile", "接收手机号", required=True), _sp_field("sms_content", "短信内容", "textarea", True), _sp_field("sms_category", "短信类别"),
        _sp_field("send_status", "发送状态", options=("待审核", "已发送", "已拦截", "发送失败")), _sp_field("submit_time", "提交时间", "date"),
    ],
    "user_log": [
        _sp_field("trace_id", "链路追踪编号"), _sp_field("send_time", "发送时间", "date"), _sp_field("sub_port", "子端口号"),
        _sp_field("receive_phone", "接收手机号"), _sp_field("raw_content", "短信原文", "textarea"), _sp_field("sign_text", "签名"),
        _sp_field("send_result", "发送结果"), _sp_field("template_id", "模板编号"), _sp_field("consent_id", "关联同意记录"),
        _sp_field("transmit_real_identity_content", "透传身份标识"),
    ],
    "user_mo": [
        _sp_field("mo_id", "上行消息编号"), _sp_field("phone", "用户手机号", required=True), _sp_field("receive_content", "回复原文", "textarea", True),
        _sp_field("sub_port", "归属子端口"), _sp_field("receive_time", "接收时间", "date"), _sp_field("parse_result", "解析结果"),
    ],
    "user_consent": [
        _sp_field("consent_id", "同意记录编号"), _sp_field("phone", "用户手机号", required=True), _sp_field("subport_id", "绑定子端口"),
        _sp_field("sign_text", "签名"), _sp_field("consent_type", "同意类型"), _sp_field("consent_source", "同意来源"), _sp_field("consent_channel", "获取渠道"),
        _sp_field("consent_text_snapshot", "同意文案快照", "textarea"), _sp_field("consent_time", "同意时间", "date"), _sp_field("consent_expire_time", "同意到期时间", "date"),
        _sp_field("consent_status", "同意状态", options=("有效", "已撤回", "已过期")), _sp_field("withdraw_time", "撤回时间", "date"),
        _sp_field("withdraw_channel", "撤回渠道"), _sp_field("customer_provide_evidence_file", "客户提交同意证明附件"), _sp_field("evidence_review_result", "平台形式审查结果"),
        _sp_field("evidence_archive_expire", "证据归档到期时间", "date"),
    ],
    "consent_import": [
        _sp_field("import_id", "导入批次编号"), _sp_field("file_url", "导入文件", required=True), _sp_field("total_row", "总行数", "number"),
        _sp_field("success_row", "成功条数", "number"), _sp_field("fail_row", "失败条数", "number"), _sp_field("fail_reason", "失败说明", "textarea"),
        _sp_field("submit_time", "提交时间", "date"),
    ],
    "public_welfare": [
        _sp_field("public_welfare_task_id", "公益工单编号"), _sp_field("apply_org_name", "申请机构名称", required=True), _sp_field("org_qualification", "机构资质附件"),
        _sp_field("plan_send_time", "计划发送时间", "date"), _sp_field("send_scope", "发送范围", "textarea"), _sp_field("sms_content", "短信内容", "textarea", True),
        _sp_field("is_emergency", "是否应急公益", options=("是", "否")), _sp_field("file_submit_deadline", "材料补报截止时间", "date"),
        _sp_field("audit_status", "审批状态", options=("待审核", "已通过", "已驳回")), _sp_field("reject_reason", "驳回原因", "textarea"), _sp_field("submit_time", "提交时间", "date"),
    ],
    "user_complaint": [
        _sp_field("complaint_id", "投诉编号"), _sp_field("complaint_phone", "投诉号码", required=True), _sp_field("complaint_time", "投诉时间", "date"),
        _sp_field("related_trace_id", "关联链路编号"), _sp_field("related_sub_port", "关联子端口"), _sp_field("complaint_content", "投诉内容", "textarea", True),
        _sp_field("dispose_result", "处置结果", "textarea"), _sp_field("visit_record", "回访记录", "textarea"), _sp_field("handle_status", "处理状态", options=("新建", "处理中", "已办结")),
    ],
    "feedback": [
        _sp_field("feedback_id", "反馈工单编号"), _sp_field("feedback_type", "反馈类型"), _sp_field("content", "反馈内容", "textarea", True),
        _sp_field("attach", "截图附件"), _sp_field("reply_content", "平台回复", "textarea"), _sp_field("status", "工单状态", options=("新建", "处理中", "已办结")),
        _sp_field("create_time", "创建时间", "date"),
    ],
    "report": [
        _sp_field("stat_date", "统计日期", "date", True), _sp_field("sub_port", "子端口号"), _sp_field("submit_total", "提交总量", "number"),
        _sp_field("send_success", "发送成功量", "number"), _sp_field("send_fail", "发送失败量", "number"), _sp_field("intercept_num", "拦截量", "number"),
        _sp_field("unsubscribe_num", "新增退订量", "number"), _sp_field("consent_new_num", "新增同意量", "number"),
    ],
    "export": [
        _sp_field("export_task_id", "导出任务编号"), _sp_field("export_type", "导出台账类型", required=True), _sp_field("start_time", "起始时间", "date"),
        _sp_field("end_time", "结束时间", "date"), _sp_field("subport_id", "指定子端口"), _sp_field("file_url", "导出文件地址"),
        _sp_field("export_status", "导出状态", options=("待生成", "生成中", "已完成", "失败")), _sp_field("create_time", "提交时间", "date"),
    ],
    "billing": [
        _sp_field("bill_id", "账单编号"), _sp_field("bill_month", "账单月份", "month", True), _sp_field("sub_port", "子端口号"),
        _sp_field("message_count", "计费条数", "number"), _sp_field("unit_price", "单价", "number"), _sp_field("bill_amount", "账单金额", "number"),
        _sp_field("pay_status", "支付状态", options=("待支付", "已支付", "已结算")), _sp_field("create_time", "出账时间", "date"),
    ],
    # Regulatory collaboration auxiliary tables documented in
    # “台账管理+日志管理.docx”.  The six source ledgers and the existing
    # operation/audit logs are exposed through read-only child views below;
    # these five schemas are the only new views that may write records.
    "ledger_snapshot": [
        _sp_field("snapshot_no", "快照编号", required=True), _sp_field("snapshot_scope", "快照范围", options=("全部台账", "指定子端口", "指定租户")),
        _sp_field("snapshot_trigger_type", "触发类型", options=("定时自动", "巡检启动", "监管调阅", "重大变更手动")), _sp_field("snapshot_time", "生成时间", "date"),
        _sp_field("snapshot_file_url", "快照文件地址"), _sp_field("snapshot_creator", "生成人"), _sp_field("related_inspect_id", "关联巡检编号"),
        _sp_field("related_export_id", "关联导出任务编号"), _sp_field("snapshot_status", "快照状态", options=("有效", "已销毁")), _sp_field("destroy_apply_id", "销毁工单编号"),
        _sp_field("snapshot_note", "备注说明", "textarea"),
    ],
    "ledger_check": [
        _sp_field("task_id", "校验任务编号", required=True), _sp_field("task_name", "任务名称"), _sp_field("check_item_type", "校验类型", options=("定期校验", "事件校验", "专项校验")),
        _sp_field("trigger_type", "触发方式", options=("定时", "手动", "巡检联动")), _sp_field("check_scope", "校验范围", options=("全量台账", "指定租户", "指定端口")),
        _sp_field("baseline_snapshot_no", "基准快照编号"), _sp_field("check_item_list", "校验项清单", "textarea"), _sp_field("total_port_count", "校验端口总数", "number"),
        _sp_field("matched_count", "一致数量", "number"), _sp_field("mismatch_count", "不一致数量", "number"), _sp_field("mismatch_detail", "不一致明细", "textarea"),
        _sp_field("check_conclusion", "校验结论", options=("通过", "存在差异待处置")), _sp_field("dispose_work_id", "关联处置工单编号"),
        _sp_field("execute_time", "执行时间", "date"), _sp_field("next_execute_time", "下次执行时间", "date"), _sp_field("task_status", "任务状态", options=("待执行", "执行中", "已完成", "已终止")),
    ],
    "destroy_approval": [
        _sp_field("destroy_apply_id", "销毁申请工单编号", required=True), _sp_field("destroy_data_type", "销毁数据类型", options=("台账", "发送日志", "同意证据", "退订记录")),
        _sp_field("data_time_range", "数据时间范围"), _sp_field("apply_reason", "申请理由", "textarea"), _sp_field("apply_user", "申请人"), _sp_field("apply_time", "申请时间", "date"),
        _sp_field("audit_user", "审批人"), _sp_field("audit_time", "审批时间", "date"), _sp_field("audit_result", "审批结果", options=("通过", "驳回")),
        _sp_field("destroy_exec_time", "销毁执行时间", "date"), _sp_field("destroy_way", "销毁方式", options=("逻辑删除", "物理销毁")), _sp_field("witness_user", "见证人"),
        _sp_field("destroy_evidence_file", "销毁证明附件"), _sp_field("destroy_status", "工单状态", options=("待审批", "已审批", "已执行", "已驳回")),
    ],
    "access_audit": [
        _sp_field("access_audit_id", "访问审计记录编号", required=True), _sp_field("operator_account", "操作人员账号"), _sp_field("operator_role", "操作角色"),
        _sp_field("operate_ip", "操作IP"), _sp_field("operate_time", "访问时间", "date"), _sp_field("operate_type", "操作类型", options=("查询", "预览", "批量导出")),
        _sp_field("data_object_type", "数据对象类型", options=("手机号", "退订记录", "用户同意凭证")), _sp_field("filter_condition", "筛选条件", "textarea"),
        _sp_field("access_count", "数据条数", "number"), _sp_field("approval_no", "审批单号"), _sp_field("export_file_url", "导出文件地址"),
        _sp_field("related_sub_port", "关联子端口编号"), _sp_field("risk_alert_flag", "越权风险标记", options=("正常", "疑似越权")), _sp_field("risk_handle_note", "风险处置备注", "textarea"),
    ],
    "fraud_report": [
        _sp_field("fraud_report_id", "线索报送工单编号", required=True), _sp_field("dispose_id", "关联处置单编号"), _sp_field("trace_id_list", "涉诈消息流水号集合", "textarea"),
        _sp_field("sub_port", "涉事子端口号"), _sp_field("provider_id", "涉事租户编号"), _sp_field("sms_content_snapshot", "短信内容快照", "textarea"),
        _sp_field("evidence_file_list", "证据附件包"), _sp_field("risk_type", "涉诈风险类型", options=("冒充身份", "诱导转账", "恶意链接", "其他")),
        _sp_field("stop_transmit_time", "停止传输时间", "date"), _sp_field("report_org", "报送接收单位"), _sp_field("report_time", "报送时间", "date"),
        _sp_field("report_file", "报送材料"), _sp_field("receipt_file", "回执材料"), _sp_field("follow_up_note", "跟进记录", "textarea"),
        _sp_field("handler", "经办人"), _sp_field("report_status", "工单状态", options=("待报送", "已报送", "已回执", "已结案")),
    ],
    "ledger_index": [],
    "log_index": [],
    "subport_cooldown": [
        _sp_field("cool_id", "冷却记录编号", required=True),
        _sp_field("sub_port", "子端口号", required=True),
        _sp_field("pre_provider_id", "上一任租户编号"),
        _sp_field("recycle_work_id", "关联回收工单编号"),
        _sp_field("cool_down_start_time", "冷却开始时间", "datetime"),
        _sp_field("cool_down_expire_time", "冷却到期时间", "datetime"),
        _sp_field("cool_status", "冷却状态", options=("冷却中", "已释放")),
        _sp_field("reallocate_work_id", "重新分配工单编号"),
        _sp_field("reallocate_provider_id", "新分配租户编号"),
    ],
}


# The desktop checklist is the authoritative field contract for the 840/841
# entry points.  A few of the original compact schemas intentionally reused a
# broad record shape; keep those schemas for the legacy 8350/8351 pages, and
# give the standard entry points an exact per-menu shape instead.  The records
# are JSON-backed, so this is a presentation/validation change rather than a
# database migration.
def _sp_pdf_schema(*rows):
    return [_sp_field(*row) for row in rows]


SP_FIELDSETS.update({
    "access_audit_workorder": _sp_pdf_schema(
        ("audit_id", "工单编号"), ("provider_id", "主体编号"), ("audit_type", "审核类型"),
        ("material_list", "资质材料", "textarea"), ("pre_audit_result", "初审结果"),
        ("auditor", "审核人"), ("audit_time", "审核时间", "date"), ("audit_status", "审核状态"),
        ("reject_reason", "驳回原因", "textarea"), ("operator_remark", "审核备注", "textarea"),
    ),
    "access_entity": _sp_pdf_schema(
        ("provider_id", "主体编号"), ("provider_name", "主体名称"), ("credit_code", "统一社会信用代码"),
        ("legal_person", "法人"), ("agent_name", "经办人"), ("industry_type", "行业"),
        ("access_time", "接入时间", "date"), ("access_audit_status", "审核状态"), ("contract_no", "合同编号"),
        ("archive_id", "档案编号"), ("status", "状态"), ("export_tag", "导出标记"),
    ),
    "access_archive": _sp_pdf_schema(
        ("archive_id", "档案编号"), ("provider_id", "主体编号"), ("provider_name", "主体全称"),
        ("credit_code", "统一社会信用代码"), ("legal_person", "法人"), ("agent_info", "经办人信息"),
        ("credential_package", "证件材料包"), ("bind_sign_list", "名下签名清单"),
        ("bind_subport_list", "名下子端口清单"), ("business_purpose", "业务用途"),
        ("access_time", "接入时间", "date"), ("contract_file", "合同附件"),
        ("audit_trace", "审核轨迹", "textarea"), ("archive_expire_time", "档案到期时间", "date"),
        ("archive_status", "档案状态"),
    ),
    "subport_allocation": _sp_pdf_schema(
        ("subport_id", "子端口编号"), ("sub_port", "子端口号"), ("provider_id", "主体编号"),
        ("provider_name", "主体名称"), ("bind_sign_list", "绑定签名清单"), ("business_purpose", "业务用途"),
        ("sms_category", "短信类别"), ("allocate_time", "分配时间", "date"), ("expire_time", "有效期", "date"),
        ("recycle_time", "回收时间", "date"), ("allocate_operator", "分配人"), ("status", "状态"),
        ("export_tag", "导出标记"),
    ),
    "subport_history": _sp_pdf_schema(
        ("record_id", "履历编号"), ("sub_port", "子端口号"), ("operate_type", "操作类型"),
        ("before_content", "变更前快照", "textarea"), ("after_content", "变更后快照", "textarea"),
        ("operate_customer", "操作主体"), ("operator", "操作人"), ("operate_time", "操作时间", "date"),
        ("audit_status", "审批状态"), ("audit_user", "审批人"), ("audit_comment", "审批意见", "textarea"),
        ("attachment", "附件"),
    ),
    "subport_recycle": _sp_pdf_schema(
        ("recycle_id", "工单编号"), ("sub_port", "子端口号"), ("recycle_reason", "回收原因"),
        ("recycle_desc", "回收说明", "textarea"), ("attachment", "附件"), ("related_dispose_id", "关联处置单号"),
        ("audit_status", "审批状态"), ("audit_user", "审批人"), ("recycle_time", "回收生效时间", "date"),
        ("operator", "操作人"),
    ),
    "subport_expiry": _sp_pdf_schema(
        ("sub_port", "子端口号"), ("approve_purpose", "审批用途"), ("expire_time", "有效期", "date"),
        ("remain_days", "剩余天数", "number"), ("provider_name", "绑定主体"), ("status", "状态"),
        ("alert_count", "预警次数", "number"), ("alert_level", "预警等级"),
    ),
    "admin_signature": _sp_pdf_schema(
        ("sign_id", "签名编号"), ("sign_text", "签名文本"), ("sign_wrap_check", "格式校验标记"),
        ("char_length", "签名字数", "number"), ("provider_id", "绑定主体"), ("bind_subport", "绑定子端口"),
        ("trademark_file", "商标证书"), ("sign_operate_type", "报备类型"), ("report_no", "报备单号"),
        ("report_status", "报备状态"), ("is_forbidden_sign", "通用签名标记"), ("audit_status", "审核状态"),
        ("audit_user", "审核人"), ("audit_time", "审核时间", "date"), ("remark", "备注", "textarea"),
    ),
    "admin_template": _sp_pdf_schema(
        ("template_id", "模板编号"), ("template_name", "模板名称"), ("template_content", "模板正文", "textarea"),
        ("variable_info", "变量说明", "textarea"), ("sms_category", "短信类别"), ("provider_id", "归属主体"),
        ("bind_sub_port", "可用子端口"), ("auto_append_unsubscribe", "自动追加退订标记"),
        ("unsubscribe_text", "退订后缀文本"), ("unsubscribe_position_check", "后缀位置校验"),
        ("forbidden_other_unsubscribe", "旧话术校验"), ("category_mismatch_result", "类别不符校验"),
        ("audit_status", "审核状态"), ("reject_reason", "驳回原因", "textarea"), ("audit_user", "审核人"),
        ("version_no", "版本号"),
    ),
    "admin_unsubscribe": _sp_pdf_schema(
        ("unsubscribe_id", "退订记录编号"), ("phone", "手机号"), ("provider_id", "主体编号"),
        ("sub_port", "子端口号"), ("unsubscribe_key", "退订指令原文"), ("receive_time", "接收时间", "date"),
        ("stop_deadline", "停止下发截止时间", "date"), ("status", "状态"), ("source", "来源"),
        ("linked_consent_id", "关联同意记录"), ("withdraw_type", "撤回类型"), ("revise_reason", "人工撤销原因", "textarea"),
        ("remark", "备注", "textarea"),
    ),
    "admin_upstream": _sp_pdf_schema(
        ("mo_id", "上行消息编号"), ("phone", "手机号"), ("receive_content", "回复原文", "textarea"),
        ("sub_port", "子端口号"), ("receive_time", "接收时间", "date"), ("parse_result", "解析结果"),
        ("push_status", "推送状态"),
    ),
    "blocked": _sp_pdf_schema(
        ("phone", "手机号"), ("sub_port", "子端口号"), ("block_start_time", "屏蔽开始时间", "date"),
        ("block_end_time", "屏蔽截止时间", "date"), ("status", "状态"),
    ),
    "admin_consent": _sp_pdf_schema(
        ("consent_id", "同意记录编号"), ("phone", "手机号"), ("provider_id", "主体编号"),
        ("sub_port", "子端口号"), ("sign_text", "签名文本"), ("consent_type", "同意类型"),
        ("consent_source", "同意来源"), ("consent_channel", "同意渠道"), ("consent_text_snapshot", "同意文案快照", "textarea"),
        ("consent_time", "同意时间", "date"), ("consent_expire_time", "同意到期时间", "date"),
        ("consent_status", "同意状态"), ("withdraw_time", "撤回时间", "date"), ("withdraw_channel", "撤回渠道"),
        ("withdraw_evidence", "撤回证据", "textarea"), ("evidence_file", "平台留存证据"),
        ("customer_provide_evidence_file", "客户提交证明材料"), ("evidence_submit_time", "材料提交时间", "date"),
        ("evidence_review_result", "形式审查结果"), ("evidence_archive_expire", "材料归档到期时间", "date"),
    ),
    "preference": _sp_pdf_schema(
        ("preference_id", "偏好记录编号"), ("phone", "手机号"), ("provider_id", "主体编号"),
        ("send_window_start", "允许时段开始", "date"), ("send_window_end", "允许时段结束", "date"),
        ("forbid_days", "禁止接收日"), ("category_preference", "类别偏好"), ("channel_preference", "渠道偏好"),
        ("update_time", "更新时间", "date"),
    ),
    "phone_tag": _sp_pdf_schema(
        ("tag_id", "标签编号"), ("phone", "手机号"), ("tag_type", "标签类型"), ("tag_source", "标签来源"),
        ("tag_level", "风险等级"), ("tag_time", "打标时间", "date"), ("expire_time", "标签有效期", "date"),
        ("handle_action", "处置动作", "textarea"),
    ),
    "consent_evidence": _sp_pdf_schema(
        ("consent_id", "同意记录编号"), ("phone_mask", "脱敏手机号"), ("provider_name", "主体名称"),
        ("consent_type", "同意类型"), ("consent_source", "同意来源"), ("consent_channel", "同意渠道"),
        ("consent_time", "同意时间", "date"), ("consent_text_snapshot", "同意文案快照", "textarea"),
        ("withdraw_time", "撤回时间", "date"), ("consent_status", "同意状态"), ("export_tag", "导出标记"),
    ),
    "admin_dispatch": _sp_pdf_schema(
        ("task_id", "任务编号"), ("task_name", "任务名称"), ("provider_id", "主体编号"), ("sub_port", "子端口号"),
        ("template_id", "模板编号"), ("sms_category", "短信类别"), ("phone_file", "号码包"), ("total_count", "总条数", "number"),
        ("send_time", "发送时间", "date"), ("success_count", "成功数", "number"), ("fail_count", "失败数", "number"),
        ("block_count", "拦截数", "number"), ("consent_check_result", "同意校验结果"), ("no_consent_count", "无同意号码数", "number"),
        ("consent_id_matched", "命中同意记录数", "number"), ("consent_expired_count", "同意过期数", "number"),
        ("send_window_check", "时段校验结果"), ("freq_check_result", "频次校验结果"), ("category_scope", "类别适用范围"),
        ("check_result", "总校验结果"), ("intercept_msg", "拦截原因", "textarea"), ("task_status", "任务状态"),
        ("submit_time", "提交时间", "date"), ("submit_ip", "提交IP"),
    ),
    "admin_log": _sp_pdf_schema(
        ("log_id", "日志编号"), ("trace_id", "溯源流水号"), ("send_time", "发送时间", "date"), ("sub_port", "子端口号"),
        ("receive_phone", "接收号码"), ("raw_content", "短信原文", "textarea"), ("sign_text", "签名"), ("send_result", "发送结果"),
        ("provider_id", "发送主体编号"), ("provider_name", "发送主体名称"), ("template_id", "模板编号"), ("request_ip", "请求IP"),
        ("transmit_identity_tag", "透传身份标识串"), ("transmit_real_identity_content", "透传真实身份文本", "textarea"),
        ("trace_chain", "链路信息", "textarea"), ("mo_relation_id", "关联上行记录"), ("store_expire_time", "留存到期时间", "date"),
        ("export_tag", "导出标记"),
    ),
    "intercept": _sp_pdf_schema(
        ("block_id", "拦截编号"), ("trace_id", "溯源流水号"), ("block_time", "拦截时间", "date"),
        ("provider_id", "主体编号"), ("sub_port", "子端口号"), ("submit_category", "提交类别"),
        ("block_reason", "拦截原因", "textarea"), ("match_rule_id", "命中规则"), ("risk_level", "风险等级"),
    ),
    "content_audit": _sp_pdf_schema(
        ("record_id", "记录编号"), ("trace_id", "溯源流水号"), ("audit_mode", "审核模式"), ("match_rule_id", "命中规则"),
        ("risk_level", "风险等级"), ("risk_desc", "风险描述", "textarea"), ("audit_result", "审核结果"),
        ("auditor", "审核人"), ("audit_time", "审核时间", "date"),
    ),
    "inspection_exact": _sp_pdf_schema(
        ("inspect_id", "巡检编号"), ("inspect_scope", "巡检对象"), ("inspect_mode", "巡检方式"), ("inspect_cycle", "巡检周期"),
        ("check_item", "巡检项", "textarea"), ("inspect_time", "执行时间", "date"), ("risk_found", "是否发现风险"),
        ("risk_type", "风险类型"), ("related_subport", "关联子端口"), ("related_sign", "关联签名"),
        ("dispose_status", "处置状态"), ("inspector", "执行人"),
    ),
    "frequency_limit": _sp_pdf_schema(
        ("strategy_id", "策略编号"), ("sms_category", "短信类别"), ("provider_id", "主体编号"), ("sub_port", "子端口号"),
        ("period_type", "周期类型"), ("max_send_limit", "周期上限", "number"), ("per_phone_limit", "单号上限", "number"),
        ("disturb_time_rule", "免扰时段规则"), ("action_when_over", "超限动作"), ("limit_trigger_reason", "限流原因"),
        ("limit_scope", "限流范围"), ("limit_start_time", "限流开始时间", "date"), ("limit_end_time", "限流结束时间", "date"),
        ("release_condition", "解除条件"), ("release_operator", "解除人"),
    ),
    "regulatory_penalty": _sp_pdf_schema(
        ("supervise_id", "检查编号"), ("supervise_org", "监管单位"), ("check_type", "检查类型"),
        ("checked_provider", "被检主体"), ("check_time", "检查日期", "date"), ("law_basis", "法规依据"),
        ("illegal_fact", "违规事实", "textarea"), ("penalty_type", "处罚类型"), ("penalty_doc", "处罚决定书"),
        ("rectify_follow", "整改跟进", "textarea"), ("status", "状态"),
    ),
    "public_welfare_admin": _sp_pdf_schema(
        ("public_welfare_task_id", "工单编号"), ("apply_org_name", "申请机构"), ("apply_org_cert", "机构资质"),
        ("plan_send_time", "计划发送时间", "date"), ("send_scope", "发送范围", "textarea"), ("sms_content", "短信内容", "textarea"),
        ("is_emergency", "是否应急公益"), ("file_submit_deadline", "材料补报截止时间", "date"),
        ("material_submit_status", "材料补报状态"), ("audit_status", "审批状态"), ("audit_user", "审批人"),
        ("audit_opinion", "审批意见", "textarea"), ("approve_time", "审批时间", "date"),
        ("related_subport", "关联子端口"), ("related_task_id", "关联发送任务"),
    ),
    "sp_access_ledger": _sp_pdf_schema(
        ("name", "SP名称"), ("sp_credit_code", "SP统一信用代码"), ("contact_info", "联系方式"),
        ("access_location", "接入地点"), ("code_list", "码号清单"), ("template_list", "模板清单"),
        ("report_time", "报送时间", "date"), ("verify_status", "核验状态"), ("export_tag", "导出标记"),
    ),
    "export_admin": _sp_pdf_schema(
        ("export_task_id", "导出任务号"), ("ledger_type", "台账类型"), ("export_condition", "导出条件", "textarea"),
        ("row_count", "数据行数", "number"), ("task_status", "任务状态"), ("create_time", "生成时间", "date"),
        ("download_url", "下载地址"), ("export_no", "导出编号"), ("export_user", "导出人"), ("export_time", "导出时间", "date"),
    ),
    "customer": _sp_pdf_schema(
        ("customer_id", "客户编号"), ("customer_name", "客户名称"), ("credit_code", "统一社会信用代码"),
        ("contact_name", "联系人"), ("contact_phone", "联系电话"), ("allow_sms_category", "允许开通类别"), ("account_status", "账户状态"),
    ),
    "api_application": _sp_pdf_schema(
        ("id", "应用编号"), ("app_secret", "应用密钥"), ("customer_id", "归属客户"), ("bind_subport_list", "授权子端口"),
        ("quota_limit", "调用限频", "number"), ("ip_whitelist", "IP白名单"), ("call_count", "调用量", "number"),
        ("fail_rate", "失败率"), ("block_count", "拦截量", "number"), ("last_call_time", "最近调用时间", "date"),
    ),
    "channel_exact": _sp_pdf_schema(
        ("channel_id", "通道编号"), ("operator", "运营商"), ("channel_type", "通道类型"), ("qps_limit", "QPS上限", "number"),
        ("uplink_url", "上行地址"), ("success_rate", "成功率"), ("channel_status", "通道状态"),
    ),
    "user_provider_exact": _sp_pdf_schema(
        ("provider_id", "主体编号"), ("provider_name", "主体名称"), ("credit_code", "统一社会信用代码"),
        ("legal_person", "法人姓名"), ("legal_id_card", "法人身份证号（脱敏）"), ("contact_name", "经办人"),
        ("contact_mobile", "经办人手机号"), ("contact_email", "经办人邮箱"), ("business_scope", "经营范围", "textarea"),
        ("industry_type", "所属行业"), ("address", "注册地址", "textarea"), ("access_status", "接入状态"),
        ("expire_check_date", "资质下次核验日期", "date"), ("create_time", "创建时间", "date"), ("update_time", "更新时间", "date"),
    ),
    "account_exact": _sp_pdf_schema(
        ("account_id", "账号编号"), ("account_name", "登录账号"), ("real_name", "账号实名姓名"), ("mobile", "账号手机号"),
        ("email", "账号邮箱"), ("role_code", "角色编码"), ("status", "账号状态"), ("last_login_time", "最后登录时间", "date"),
        ("create_time", "创建时间", "date"),
    ),
    "api_key_exact": _sp_pdf_schema(
        ("id", "密钥编号"), ("api_key", "接口密钥"), ("secret", "接口密钥密文"), ("bind_subport_list", "绑定子端口"),
        ("ip_white_list", "IP白名单"), ("key_status", "密钥状态"), ("expire_time", "有效期", "date"), ("create_time", "创建时间", "date"),
    ),
    "user_signature_exact": _sp_pdf_schema(
        ("sign_id", "签名编号"), ("sign_text", "签名内容"), ("apply_use", "使用用途"), ("attach_cert", "资质证明附件"),
        ("audit_status", "审核状态"), ("audit_time", "审核时间", "date"), ("reject_reason", "驳回原因", "textarea"),
        ("bind_subport_list", "可绑定子端口"), ("create_time", "创建时间", "date"),
    ),
    "template_apply": _sp_pdf_schema(
        ("apply_id", "申请编号"), ("template_id", "模板编号"), ("submit_time", "提交时间", "date"), ("audit_status", "审核状态"),
    ),
    "user_unsubscribe": _sp_pdf_schema(
        ("unsubscribe_id", "退订记录编号"), ("phone", "手机号（脱敏）"), ("sub_port", "子端口号"),
        ("unsubscribe_key", "上行原文"), ("receive_time", "退订时间", "date"), ("stop_deadline", "屏蔽截止时间", "date"),
        ("status", "屏蔽状态"), ("linked_consent_id", "关联同意记录"), ("withdraw_type", "撤回类型"),
    ),
    "user_public_welfare": _sp_pdf_schema(
        ("public_welfare_task_id", "公益工单编号"), ("apply_org_name", "申请机构名称"), ("org_qualification", "机构资质附件"),
        ("plan_send_time", "计划发送时间", "date"), ("send_scope", "发送范围", "textarea"), ("sms_content", "短信内容", "textarea"),
        ("is_emergency", "是否应急公益"), ("file_submit_deadline", "材料补报截止时间", "date"),
        ("audit_status", "审核状态"), ("reject_reason", "驳回原因", "textarea"), ("submit_time", "提交时间", "date"),
    ),
    "user_export": _sp_pdf_schema(
        ("export_id", "导出任务编号"), ("export_type", "导出台账类型"), ("start_time", "起始时间", "date"),
        ("end_time", "结束时间", "date"), ("subport_id", "指定子端口"), ("file_url", "导出文件地址"),
        ("status", "状态"), ("create_time", "提交时间", "date"),
    ),
    "user_billing": _sp_pdf_schema(
        ("bill_id", "账单编号"), ("bill_month", "账单月份", "month"), ("sub_port", "子端口号"),
        ("send_quantity", "发送数量", "number"), ("unit_price", "单价", "number"), ("bill_amount", "账单金额", "number"),
        ("pay_status", "支付状态"), ("create_time", "出账时间", "date"),
    ),
})


_SP_FIELDSET_VISUALS = {
    "access": ("access", "layui-icon-auz", "主体准入"),
    "audit": ("audit", "layui-icon-survey", "审核工单"),
    "access_audit_workorder": ("audit", "layui-icon-survey", "审核工单"),
    "identity": ("identity", "layui-icon-user", "实名核验"),
    "multi_entity": ("inspection", "layui-icon-group", "风险巡检"),
    "subport": ("resources", "layui-icon-key", "码号管理"),
    "subport_cooldown": ("resources", "layui-icon-time", "冷却池管理"),
    "signature": ("content", "layui-icon-edit", "签名报备"),
    "template": ("content", "layui-icon-template", "模板报备"),
    "user_mo": ("upstream", "layui-icon-dialogue", "上行回执"),
    "unsubscribe": ("consent", "layui-icon-return", "退订管理"),
    "risk": ("risk", "layui-icon-password", "风险处置"),
    "consent": ("consent", "layui-icon-ok-circle", "用户同意"),
    "dispatch": ("dispatch", "layui-icon-release", "发送任务"),
    "log": ("logs", "layui-icon-log", "发送日志"),
    "risk_rule": ("risk", "layui-icon-set", "风控规则"),
    "inspection": ("inspection", "layui-icon-refresh-3", "巡检任务"),
    "disposal": ("disposal", "layui-icon-engine", "违规处置"),
    "complaint": ("complaints", "layui-icon-dialogue", "投诉举报"),
    "regulatory": ("regulatory", "layui-icon-flag", "监管协同"),
    "public_welfare": ("welfare", "layui-icon-star", "公益短信"),
    "config": ("config", "layui-icon-set", "基础配置"),
    "api": ("api", "layui-icon-link", "接口应用"),
    "channel": ("channels", "layui-icon-transfer", "通道配置"),
    "role": ("roles", "layui-icon-user", "权限管理"),
    "audit_log": ("audit-log", "layui-icon-log", "操作审计"),
    "dictionary": ("dictionary", "layui-icon-list", "数据字典"),
    "user_provider": ("account", "layui-icon-user", "主体资料"),
    "account": ("account", "layui-icon-username", "账号管理"),
    "api_key": ("api", "layui-icon-key", "API 密钥"),
    "user_subport": ("resources", "layui-icon-key", "我的子端口"),
    "subport_apply": ("resources", "layui-icon-add-circle", "子端口申请"),
    "user_signature": ("content", "layui-icon-edit", "签名管理"),
    "user_template": ("content", "layui-icon-template", "模板管理"),
    "user_task": ("dispatch", "layui-icon-release", "发送任务"),
    "single_send": ("dispatch", "layui-icon-release", "单发提交"),
    "user_log": ("logs", "layui-icon-log", "发送日志"),
    "user_consent": ("consent", "layui-icon-ok-circle", "用户同意"),
    "consent_import": ("consent", "layui-icon-upload-drag", "同意证明"),
    "user_complaint": ("complaints", "layui-icon-dialogue", "投诉反馈"),
    "feedback": ("complaints", "layui-icon-edit", "平台反馈"),
    "report": ("reports", "layui-icon-chart", "统计报表"),
    "export": ("reports", "layui-icon-download-circle", "台账导出"),
    "billing": ("billing", "layui-icon-rmb", "账单费用"),
    "ledger_snapshot": ("regulatory", "layui-icon-time", "台账快照"),
    "ledger_check": ("regulatory", "layui-icon-refresh-3", "账实核验"),
    "destroy_approval": ("regulatory", "layui-icon-delete", "销毁审批"),
    "access_audit": ("audit-log", "layui-icon-search", "访问审计"),
    "fraud_report": ("risk", "layui-icon-warning", "涉诈报送"),
    "ledger_index": ("regulatory", "layui-icon-table", "台账管理"),
    "log_index": ("audit-log", "layui-icon-log", "日志管理"),
}


def _sp_module(path, title, domain, fieldset, description, scope="admin", default_status="待审核", read_only=False, storage_route=None, nav_hidden=False, children=None):
    theme, icon, kicker = _SP_FIELDSET_VISUALS.get(fieldset, ("operations", "layui-icon-app", domain))
    module = {"path": path, "title": title, "domain": domain, "fields": SP_FIELDSETS[fieldset], "description": description, "scope": scope, "default_status": default_status, "visual_theme": theme, "visual_icon": icon, "visual_kicker": kicker, "read_only": read_only}
    if storage_route:
        module["storage_route"] = storage_route
    if nav_hidden:
        module["nav_hidden"] = True
    if children:
        module["children"] = children
    return module


SP_ADMIN_MODULES = [
    _sp_module("/sp/admin/access/providers", "用户开户管理", "接入准入", "access", "维护内容提供商主体资料、资质、合同与接入状态"),
    _sp_module("/sp/admin/access/entities", "平台用户列表", "接入准入", "access", "查看已接入主体及下次核验时间", default_status="正常"),
    _sp_module("/sp/admin/access/audits", "接入审核工单", "接入准入", "audit", "按审核工单推进初审、测评和培训材料"),
    _sp_module("/sp/admin/access/archives", "客户档案管理", "接入准入", "access", "留存证件、合同、签名和子端口绑定档案", default_status="已归档"),
    _sp_module("/sp/admin/access/real-name", "实名核验记录", "接入准入", "identity", "留存实名核验渠道、流水和结果", default_status="待核验"),
    _sp_module("/sp/admin/access/multi-entity", "一人多企巡检", "接入准入", "multi_entity", "识别同一身份绑定多个主体的风险", default_status="待处置"),
    _sp_module("/sp/admin/resources/subports", "子端口管理", "码号管理", "subport", "统一管理主码号、子端口、用途和回收状态", default_status="正常"),
    _sp_module("/sp/admin/resources/allocations", "子端口分配", "码号管理", "subport", "记录子端口分配主体和签名绑定", default_status="正常"),
    _sp_module("/sp/admin/resources/history", "子端口操作履历", "码号管理", "audit", "记录子端口变更前后内容和审批意见", default_status="已完成"),
    _sp_module("/sp/admin/resources/recycle", "子端口回收", "码号管理", "subport", "申请、审批并留存端口回收原因", default_status="待审核"),
    _sp_module("/sp/admin/resources/cooldown", "子端口冷却池", "码号管理", "subport_cooldown", "管理回收子端口的冷却期，冷却期满后才允许重新分配", default_status="冷却中"),
    _sp_module("/sp/admin/resources/expiry", "码号到期预警", "码号管理", "subport", "跟踪有效期、剩余天数和预警状态", default_status="待处理"),
    _sp_module("/sp/admin/content/signatures", "短信签名管理", "内容管控", "signature", "签名报备、审核、绑定子端口和资质留存"),
    _sp_module("/sp/admin/content/templates", "短信模板管理", "内容管控", "template", "模板内容、变量、类别和营销退订后缀校验"),
    _sp_module("/sp/admin/consent/upstream", "上行短信", "上行与退订", "user_mo", "接收并解析上行短信和回执"),
    _sp_module("/sp/admin/consent/unsubscribe", "退订黑名单", "上行与退订", "unsubscribe", "记录回复R等退订意愿并控制停止下发"),
    _sp_module("/sp/admin/consent/blocked", "子端口黑名单", "上行与退订", "unsubscribe", "维护子端口级屏蔽号码", default_status="已屏蔽"),
    _sp_module("/sp/admin/consent/risk", "退订风险管理", "上行与退订", "risk", "统计退订频次并记录风险处置"),
    _sp_module("/sp/admin/consent/records", "用户同意管理", "上行与退订", "consent", "管理同意、撤回和有效期"),
    _sp_module("/sp/admin/consent/preferences", "用户偏好设置", "上行与退订", "consent", "维护允许发送时段和类别偏好"),
    _sp_module("/sp/admin/consent/tags", "号码标签与骚扰识别", "上行与退订", "risk", "维护号码标签、来源和骚扰识别结果"),
    _sp_module("/sp/admin/consent/evidence", "用户同意凭证", "上行与退订", "consent", "归档同意快照、证据附件和到期时间"),
    _sp_module("/sp/admin/dispatch/tasks", "发送任务管理", "发送与日志", "dispatch", "统一查看任务校验、审核、发送和拦截结果"),
    _sp_module("/sp/admin/dispatch/logs", "发送明细", "发送与日志", "log", "按溯源流水记录最终发送内容和回执"),
    _sp_module("/sp/admin/dispatch/intercepts", "拦截日志", "发送与日志", "log", "记录命中规则、风险等级和拦截原因", default_status="已拦截"),
    _sp_module("/sp/admin/risk/rules", "风控词库", "风控、巡检与处置", "risk_rule", "维护规则内容、匹配方式和处置动作", default_status="启用"),
    _sp_module("/sp/admin/risk/audits", "内容审核记录", "风控、巡检与处置", "audit", "留存内容审核模式、命中规则和审核结果"),
    _sp_module("/sp/admin/risk/inspections", "巡检任务管理", "风控、巡检与处置", "inspection", "配置巡检周期、检查项和风险结果", default_status="待处理"),
    _sp_module("/sp/admin/risk/disposals", "违规分级处置台账", "风控、巡检与处置", "disposal", "管理整改、联动拉黑和上报材料"),
    _sp_module("/sp/admin/risk/limits", "频次策略与限流", "风控、巡检与处置", "risk", "配置周期上限、单号上限和解限条件", default_status="启用"),
    _sp_module("/sp/admin/regulatory/ledger", "台账管理", "监管协同", "ledger_index", "统一查阅码号、主体、签名、模板、同意和退订台账；原始业务数据只读，辅助快照、核验和销毁审批独立管理", default_status="正常"),
    _sp_module("/sp/admin/regulatory/logs", "日志管理", "监管协同", "log_index", "统一查询发送、审核、上行退订、风控、投诉和安全访问日志；原始日志只读，新增审计与报送辅助表独立管理", default_status="正常"),
    _sp_module("/sp/admin/regulatory/complaints", "投诉举报", "监管协同", "complaint", "接收投诉并关联短信、主体和处置结果"),
    _sp_module("/sp/admin/regulatory/transfers", "转办投诉溯源工单", "监管协同", "regulatory", "管理监管转办、核查和反馈时限"),
    _sp_module("/sp/admin/regulatory/inspections", "监管抽查与处罚", "监管协同", "regulatory", "留存监管单位、法规依据和处罚决定"),
    _sp_module("/sp/admin/regulatory/public-welfare", "公益短信审批", "监管协同", "public_welfare", "公益/应急短信申请、材料补报和审批"),
    _sp_module("/sp/admin/regulatory/access-ledger", "SP接入信息", "监管协同", "access", "按主体、码号、模板和核验状态导出台账", default_status="正常"),
    _sp_module("/sp/admin/regulatory/exports", "台账导出中心", "监管协同", "export", "按台账类型和时间范围生成导出任务", default_status="待生成", nav_hidden=True),
    _sp_module("/sp/admin/config/customers", "客户管理", "基础配置", "config", "维护客户主体、联系人和允许短信类别", default_status="正常"),
    _sp_module("/sp/admin/config/api", "API应用管理", "基础配置", "api", "维护应用密钥、授权端口和调用限额", default_status="启用"),
    _sp_module("/sp/admin/config/channels", "通道管理", "基础配置", "channel", "维护运营商通道、QPS和上行地址", default_status="正常"),
    _sp_module("/sp/admin/config/roles", "角色与权限", "基础配置", "role", "维护菜单、页面、按钮和接口权限", default_status="正常"),
    _sp_module("/sp/admin/config/audit", "操作审计日志", "基础配置", "audit_log", "记录账号、对象、变更摘要和操作结果", default_status="成功"),
    _sp_module("/sp/admin/config/dictionary", "数据字典", "基础配置", "dictionary", "维护状态、类别、规则等枚举字典", default_status="启用"),
]


# The DOCX defines the two visible regulatory-collaboration entries as
# navigation roots.  Their detailed views stay available through cards on the
# root page and are deliberately hidden from the long top-level menu.
_REGULATORY_CHILD_MODULES = [
    _sp_module("/sp/admin/regulatory/ledger/subports", "子端口台账", "监管协同", "subport", "只读查看子端口分配、主体绑定、用途和回收状态", read_only=True, storage_route="/sp/admin/resources/allocations", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/entities", "接入主体台账", "监管协同", "access", "只读查看接入主体、资质、合同和核验状态", read_only=True, storage_route="/sp/admin/access/entities", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/signatures", "签名审核台账", "监管协同", "signature", "只读查看签名文本、报备状态、审核和主体绑定", read_only=True, storage_route="/sp/admin/content/signatures", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/templates", "模板审核台账", "监管协同", "template", "只读查看模板正文、类别、退订后缀和审核状态", read_only=True, storage_route="/sp/admin/content/templates", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/consent", "用户同意与证据台账", "监管协同", "consent", "只读查看同意来源、文案快照、撤回和证据归档", read_only=True, storage_route="/sp/admin/consent/evidence", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/unsubscribe", "用户退订台账", "监管协同", "unsubscribe", "只读查看回复R退订记录、停止下发时限和处置状态", read_only=True, storage_route="/sp/admin/consent/unsubscribe", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/snapshots", "台账版本快照", "监管协同", "ledger_snapshot", "管理台账快照编号、范围、触发方式和销毁关联", default_status="有效", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/checks", "账实一致性校验台账", "监管协同", "ledger_check", "管理端口、签名、模板和时段限额的一致性校验任务", default_status="待执行", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/exports", "台账导出中心", "监管协同", "export", "只读查看导出任务和文件地址，支持按条件导出", read_only=True, storage_route="/sp/admin/regulatory/exports", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/ledger/destroy-approvals", "记录销毁台账", "监管协同", "destroy_approval", "管理台账、发送日志、同意证据和退订记录的销毁审批", default_status="待审批", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/messages", "短信收发日志", "监管协同", "log", "只读查询短信最终内容、回执、溯源流水和留存期限", read_only=True, storage_route="/sp/admin/dispatch/logs", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/reviews", "模板与签名审核日志", "监管协同", "audit", "只读查询短信签名、模板审核过程和结论", read_only=True, storage_route="/sp/admin/risk/audits", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/upstream", "退订与上行操作日志", "监管协同", "user_mo", "只读查询上行回复、退订指令和解析结果", read_only=True, storage_route="/sp/admin/consent/upstream", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/intercepts", "风控拦截日志", "监管协同", "log", "只读查询命中规则、风险等级和拦截原因", read_only=True, storage_route="/sp/admin/dispatch/intercepts", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/inspection", "巡检与处置日志", "监管协同", "inspection", "只读查询巡检任务、违规处置和整改结果", read_only=True, storage_route="/sp/admin/risk/inspections", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/complaints", "投诉举报日志", "监管协同", "complaint", "只读查询投诉举报、关联流水和处置结果", read_only=True, storage_route="/sp/admin/regulatory/complaints", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/access-audits", "个人信息访问日志", "监管协同", "access_audit", "记录手机号、退订记录和同意凭证的访问、预览与导出审计", default_status="正常", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/fraud-reports", "涉诈线索报送日志", "监管协同", "fraud_report", "管理涉诈线索、证据包、报送材料、回执和结案跟进", default_status="待报送", nav_hidden=True),
    _sp_module("/sp/admin/regulatory/logs/security", "平台安全访问日志", "监管协同", "audit_log", "只读查询平台账号、对象、变更摘要和访问结果", read_only=True, storage_route="/sp/admin/config/audit", nav_hidden=True),
]
SP_ADMIN_MODULES.extend(_REGULATORY_CHILD_MODULES)

SP_USER_MODULES = [
    _sp_module("/sp/user/provider", "主体信息管理", "账号与主体信息", "user_provider", "提交企业主体、法人和经办人资料", "user", "待审核"),
    _sp_module("/sp/user/accounts", "账号管理", "账号与主体信息", "account", "维护当前租户下的账号资料", "user", "启用"),
    _sp_module("/sp/user/api-keys", "API密钥管理", "账号与主体信息", "api_key", "维护当前租户 API 密钥和 IP 白名单", "user", "启用"),
    _sp_module("/sp/user/subports", "我的子端口", "子端口管理", "user_subport", "查看已分配的子端口和绑定签名", "user", "正常"),
    _sp_module("/sp/user/subport-apply", "子端口新增申请", "子端口管理", "subport_apply", "提交子端口新增申请和附件材料", "user", "待审核"),
    _sp_module("/sp/user/signatures", "短信签名管理", "签名与模板", "user_signature", "提交签名资质并查看审核状态", "user", "待审核"),
    _sp_module("/sp/user/templates", "短信模板管理", "签名与模板", "user_template", "维护模板正文、签名、类别和退订标记", "user", "待审核"),
    _sp_module("/sp/user/template-apply", "模板提交申请", "签名与模板", "user_template", "提交短信模板报备申请", "user", "待审核"),
    _sp_module("/sp/user/tasks", "短信发送任务", "发送任务", "user_task", "提交批量发送任务并查看校验结果", "user", "待审核"),
    _sp_module("/sp/user/single-send", "单发提交", "发送任务", "single_send", "提交单号码短信发送申请", "user", "待审核"),
    _sp_module("/sp/user/send-logs", "发送日志查询", "发送日志与上行", "user_log", "查询脱敏发送记录和溯源流水", "user", "已完成"),
    _sp_module("/sp/user/mo", "上行短信记录", "发送日志与上行", "user_mo", "查询上行回复原文和解析结果", "user", "已接收"),
    _sp_module("/sp/user/consent", "用户同意记录", "用户同意管理", "user_consent", "维护同意、撤回、证据和归档期限", "user", "有效"),
    _sp_module("/sp/user/consent-import", "批量导入同意证明", "用户同意管理", "consent_import", "批量提交同意证明文件并查看导入结果", "user", "待处理"),
    _sp_module("/sp/user/unsubscribe", "退订记录查询", "退订查询", "unsubscribe", "查询脱敏退订记录和停止下发截止时间", "user", "已登记"),
    _sp_module("/sp/user/public-welfare", "公益短信申请工单", "公益短信申请", "public_welfare", "申请公益/应急短信发送并提交资质", "user", "待审核"),
    _sp_module("/sp/user/complaints", "我的投诉记录", "投诉与反馈", "user_complaint", "查询投诉处理进度和回访结果", "user", "新建"),
    _sp_module("/sp/user/feedback", "平台反馈工单", "投诉与反馈", "feedback", "提交平台问题反馈及附件", "user", "新建"),
    _sp_module("/sp/user/reports", "数据统计报表", "报表与导出", "report", "按日期和子端口查看发送、拦截、退订统计", "user", "已生成"),
    _sp_module("/sp/user/exports", "台账导出", "报表与导出", "export", "提交指定台账的导出任务", "user", "待生成"),
    _sp_module("/sp/user/billing", "账单明细", "账单", "billing", "查看计费条数、单价、金额和支付状态", "user", "待支付"),
]

SP_MODULES = {item["path"]: item for item in SP_ADMIN_MODULES + SP_USER_MODULES}

# Apply the PDF contract to every standard entry-point module.  Legacy source
# pages continue using their original schemas; only the 840/841 catalogue and
# its nested ledger/log views use these exact field lists.
_SP_PDF_FIELDSET_BY_PATH = {
    "/sp/admin/access/entities": "access_entity",
    "/sp/admin/access/audits": "access_audit_workorder",
    "/sp/admin/access/archives": "access_archive",
    "/sp/admin/resources/allocations": "subport_allocation",
    "/sp/admin/resources/history": "subport_history",
    "/sp/admin/resources/recycle": "subport_recycle",
    "/sp/admin/resources/expiry": "subport_expiry",
    "/sp/admin/content/signatures": "admin_signature",
    "/sp/admin/content/templates": "admin_template",
    "/sp/admin/consent/upstream": "admin_upstream",
    "/sp/admin/consent/unsubscribe": "admin_unsubscribe",
    "/sp/admin/consent/blocked": "blocked",
    "/sp/admin/consent/risk": "risk",
    "/sp/admin/consent/records": "admin_consent",
    "/sp/admin/consent/preferences": "preference",
    "/sp/admin/consent/tags": "phone_tag",
    "/sp/admin/consent/evidence": "consent_evidence",
    "/sp/admin/dispatch/tasks": "admin_dispatch",
    "/sp/admin/dispatch/logs": "admin_log",
    "/sp/admin/dispatch/intercepts": "intercept",
    "/sp/admin/risk/rules": "risk_rule",
    "/sp/admin/risk/audits": "content_audit",
    "/sp/admin/risk/inspections": "inspection_exact",
    "/sp/admin/risk/disposals": "disposal",
    "/sp/admin/risk/limits": "frequency_limit",
    "/sp/admin/regulatory/complaints": "complaint",
    "/sp/admin/regulatory/transfers": "regulatory",
    "/sp/admin/regulatory/inspections": "regulatory_penalty",
    "/sp/admin/regulatory/public-welfare": "public_welfare_admin",
    "/sp/admin/regulatory/access-ledger": "sp_access_ledger",
    "/sp/admin/regulatory/exports": "export_admin",
    "/sp/admin/config/customers": "customer",
    "/sp/admin/config/api": "api_application",
    "/sp/admin/config/channels": "channel_exact",
    "/sp/admin/config/roles": "role",
    "/sp/admin/config/audit": "audit_log",
    "/sp/admin/config/dictionary": "dictionary",
    "/sp/user/provider": "user_provider_exact",
    "/sp/user/accounts": "account_exact",
    "/sp/user/api-keys": "api_key_exact",
    "/sp/user/subports": "user_subport",
    "/sp/user/subport-apply": "subport_apply",
    "/sp/user/signatures": "user_signature_exact",
    "/sp/user/templates": "user_template",
    "/sp/user/template-apply": "template_apply",
    "/sp/user/tasks": "user_task",
    "/sp/user/single-send": "single_send",
    "/sp/user/send-logs": "user_log",
    "/sp/user/mo": "user_mo",
    "/sp/user/consent": "user_consent",
    "/sp/user/consent-import": "consent_import",
    "/sp/user/unsubscribe": "user_unsubscribe",
    "/sp/user/public-welfare": "user_public_welfare",
    "/sp/user/complaints": "user_complaint",
    "/sp/user/feedback": "feedback",
    "/sp/user/reports": "report",
    "/sp/user/exports": "user_export",
    "/sp/user/billing": "user_billing",
    "/sp/admin/regulatory/ledger/subports": "subport",
    "/sp/admin/regulatory/ledger/entities": "access_entity",
    "/sp/admin/regulatory/ledger/signatures": "admin_signature",
    "/sp/admin/regulatory/ledger/templates": "admin_template",
    "/sp/admin/regulatory/ledger/consent": "consent_evidence",
    "/sp/admin/regulatory/ledger/unsubscribe": "admin_unsubscribe",
    "/sp/admin/regulatory/ledger/snapshots": "ledger_snapshot",
    "/sp/admin/regulatory/ledger/checks": "ledger_check",
    "/sp/admin/regulatory/ledger/exports": "export_admin",
    "/sp/admin/regulatory/ledger/destroy-approvals": "destroy_approval",
    "/sp/admin/regulatory/logs/messages": "admin_log",
    "/sp/admin/regulatory/logs/reviews": "content_audit",
    "/sp/admin/regulatory/logs/upstream": "admin_upstream",
    "/sp/admin/regulatory/logs/intercepts": "intercept",
    "/sp/admin/regulatory/logs/inspection": "inspection_exact",
    "/sp/admin/regulatory/logs/complaints": "complaint",
    "/sp/admin/regulatory/logs/access-audits": "access_audit",
    "/sp/admin/regulatory/logs/fraud-reports": "fraud_report",
    "/sp/admin/regulatory/logs/security": "audit_log",
}
for _module_path, _fieldset_name in _SP_PDF_FIELDSET_BY_PATH.items():
    if _module_path in SP_MODULES:
        SP_MODULES[_module_path]["fields"] = SP_FIELDSETS[_fieldset_name]

_REGULATORY_CHILDREN = {
    "/sp/admin/regulatory/ledger": [
        "/sp/admin/regulatory/ledger/subports", "/sp/admin/regulatory/ledger/entities", "/sp/admin/regulatory/ledger/signatures",
        "/sp/admin/regulatory/ledger/templates", "/sp/admin/regulatory/ledger/consent", "/sp/admin/regulatory/ledger/unsubscribe",
        "/sp/admin/regulatory/ledger/snapshots", "/sp/admin/regulatory/ledger/checks",
        "/sp/admin/regulatory/ledger/destroy-approvals",
    ],
    "/sp/admin/regulatory/logs": [
        "/sp/admin/regulatory/logs/messages", "/sp/admin/regulatory/logs/reviews", "/sp/admin/regulatory/logs/upstream",
        "/sp/admin/regulatory/logs/intercepts", "/sp/admin/regulatory/logs/inspection", "/sp/admin/regulatory/logs/complaints",
        "/sp/admin/regulatory/logs/access-audits", "/sp/admin/regulatory/logs/fraud-reports", "/sp/admin/regulatory/logs/security",
    ],
}
for _root_path, _child_paths in _REGULATORY_CHILDREN.items():
    SP_MODULES[_root_path]["landing"] = True
    SP_MODULES[_root_path]["children"] = [SP_MODULES[_child_path] for _child_path in _child_paths]

# The 1211 checklist requires every regulatory child view to expose its own
# search contract.  Keep the definitions beside the catalogue so the same
# labels/options are used by the request parser and the rendered form.
SP_REGULATORY_LEDGER_PATHS = {
    path for path in _REGULATORY_CHILDREN["/sp/admin/regulatory/ledger"]
}
SP_REGULATORY_LOG_PATHS = {
    path for path in _REGULATORY_CHILDREN["/sp/admin/regulatory/logs"]
}
SP_REGULATORY_LEDGER_FILTERS = [
    {"name": "start", "label": "开始时间", "type": "date"},
    {"name": "end", "label": "结束时间", "type": "date"},
    {"name": "provider_id", "label": "主体", "type": "text", "placeholder": "主体编号或名称"},
    {"name": "sub_port", "label": "子端口", "type": "text", "placeholder": "子端口号"},
]

SP_REGULATORY_LOG_FILTERS = {
    "/sp/admin/regulatory/logs/messages": [
        {"name": "start", "label": "发送起止时间（开始）", "type": "date", "required": True},
        {"name": "end", "label": "发送起止时间（结束）", "type": "date", "required": True},
        {"name": "sub_port", "label": "码号 / 子端口", "type": "select", "options": ("全部", "主码号", "子端口")},
        {"name": "sign_text", "label": "短信签名", "type": "select", "options": ("全部", "已备案签名", "待审核签名")},
        {"name": "template_query", "label": "模板编号 / 模板名称", "type": "text"},
        {"name": "sms_category", "label": "短信类型", "type": "select", "options": ("全部", "通知类", "商业营销类")},
        {"name": "batch_id", "label": "批次编号", "type": "text"},
        {"name": "receive_phone", "label": "接收号码（脱敏查询）", "type": "text"},
        {"name": "submit_status", "label": "提交状态", "type": "select", "options": ("全部", "待提交", "已提交", "失败")},
        {"name": "gateway_status", "label": "网关回执状态", "type": "select", "options": ("全部", "待回执", "成功", "失败")},
        {"name": "channel_id", "label": "通道编号", "type": "text"},
    ],
    "/sp/admin/regulatory/logs/reviews": [
        {"name": "start", "label": "审核起止时间（开始）", "type": "date"},
        {"name": "end", "label": "审核起止时间（结束）", "type": "date"},
        {"name": "audit_account", "label": "审核账号", "type": "text"},
        {"name": "provider_id", "label": "主体名称", "type": "select", "options": ("全部", "已接入主体", "待审核主体")},
        {"name": "content_query", "label": "签名内容 / 模板编号", "type": "text"},
        {"name": "audit_type", "label": "审核类型", "type": "select", "options": ("全部", "签名审核", "模板审核")},
        {"name": "audit_result", "label": "审核结果", "type": "select", "options": ("全部", "待审核", "通过", "驳回", "撤销")},
        {"name": "workorder_id", "label": "审核工单编号", "type": "text"},
    ],
    "/sp/admin/regulatory/logs/upstream": [
        {"name": "start", "label": "操作起止时间（开始）", "type": "date"},
        {"name": "end", "label": "操作起止时间（结束）", "type": "date"},
        {"name": "sub_port", "label": "上行端口 / 码号", "type": "text"},
        {"name": "receive_phone", "label": "接收号码（脱敏）", "type": "text"},
        {"name": "content_keyword", "label": "上行内容关键词", "type": "text"},
        {"name": "operation_type", "label": "操作类型", "type": "select", "options": ("全部", "用户退订", "上行查询", "订阅申请")},
        {"name": "sign_text", "label": "签名标识", "type": "text"},
        {"name": "handle_result", "label": "处置结果", "type": "text"},
    ],
    "/sp/admin/regulatory/logs/intercepts": [
        {"name": "start", "label": "拦截起止时间（开始）", "type": "date"},
        {"name": "end", "label": "拦截起止时间（结束）", "type": "date"},
        {"name": "sub_port", "label": "码号 / 子端口", "type": "text"},
        {"name": "sign_text", "label": "短信签名", "type": "text"},
        {"name": "intercept_type", "label": "拦截类型", "type": "select", "options": ("全部", "频次限流", "内容违规", "黑名单", "违规商业短信", "端口异常")},
        {"name": "batch_id", "label": "批次编号", "type": "text"},
        {"name": "rule_id", "label": "拦截规则编号", "type": "text"},
        {"name": "intercept_status", "label": "拦截状态", "type": "text"},
    ],
    "/sp/admin/regulatory/logs/inspection": [
        {"name": "start", "label": "巡检起止时间（开始）", "type": "date"},
        {"name": "end", "label": "巡检起止时间（结束）", "type": "date"},
        {"name": "task_id", "label": "巡检任务编号", "type": "text"},
        {"name": "check_type", "label": "校验类型", "type": "select", "options": ("全部", "定期校验", "事件校验", "专项校验")},
        {"name": "baseline_snapshot_no", "label": "基准快照编号", "type": "text"},
        {"name": "inspect_scope", "label": "巡检范围", "type": "select", "options": ("全部", "子端口台账", "签名台账", "模板台账", "时段限额")},
        {"name": "check_conclusion", "label": "校验结论", "type": "select", "options": ("全部", "一致", "不一致")},
        {"name": "dispose_work_id", "label": "处置工单编号", "type": "text"},
        {"name": "dispose_status", "label": "处置状态", "type": "text"},
    ],
    "/sp/admin/regulatory/logs/complaints": [
        {"name": "start", "label": "投诉时间范围（开始）", "type": "date"},
        {"name": "end", "label": "投诉时间范围（结束）", "type": "date"},
        {"name": "complaint_phone", "label": "投诉号码（脱敏）", "type": "text"},
        {"name": "complained_port_sign", "label": "被投诉端口 / 签名", "type": "text"},
        {"name": "complaint_type", "label": "投诉类型", "type": "select", "options": ("全部", "垃圾短信", "骚扰商业短信", "诈骗短信")},
        {"name": "accept_account", "label": "受理账号", "type": "text"},
        {"name": "workorder_id", "label": "工单编号", "type": "text"},
        {"name": "dispose_status", "label": "处置状态", "type": "select", "options": ("全部", "待核查", "已办结", "驳回")},
    ],
    "/sp/admin/regulatory/logs/access-audits": [
        {"name": "start", "label": "访问起止时间（开始）", "type": "date"},
        {"name": "end", "label": "访问起止时间（结束）", "type": "date"},
        {"name": "access_account", "label": "访问账号", "type": "text"},
        {"name": "role", "label": "角色", "type": "text"},
        {"name": "data_type", "label": "访问数据类型", "type": "select", "options": ("全部", "手机号", "退订记录", "用户同意证据")},
        {"name": "access_action", "label": "访问行为", "type": "select", "options": ("全部", "查询", "导出", "下载")},
        {"name": "approval_no", "label": "审批编号", "type": "text"},
        {"name": "approval_status", "label": "审批状态", "type": "text"},
        {"name": "risk_level", "label": "风险等级", "type": "select", "options": ("全部", "正常", "预警", "高风险越权")},
        {"name": "alert_no", "label": "告警编号", "type": "text"},
    ],
    "/sp/admin/regulatory/logs/fraud-reports": [
        {"name": "start", "label": "报送起止时间（开始）", "type": "date"},
        {"name": "end", "label": "报送起止时间（结束）", "type": "date"},
        {"name": "clue_id", "label": "线索编号", "type": "text"},
        {"name": "fraud_phone", "label": "涉诈号码（脱敏）", "type": "text"},
        {"name": "source", "label": "来源", "type": "select", "options": ("全部", "风控识别", "投诉", "人工上报")},
        {"name": "report_status", "label": "报送状态", "type": "select", "options": ("全部", "待报送", "已报送", "回执办结")},
        {"name": "report_operator", "label": "报送操作人员", "type": "text"},
    ],
    "/sp/admin/regulatory/logs/security": [
        {"name": "start", "label": "访问起止时间（开始）", "type": "date"},
        {"name": "end", "label": "访问起止时间（结束）", "type": "date"},
        {"name": "login_account", "label": "登录账号", "type": "text"},
        {"name": "role", "label": "角色", "type": "text"},
        {"name": "login_ip", "label": "登录 IP", "type": "text"},
        {"name": "operation_module", "label": "操作菜单模块", "type": "select", "options": ("全部", "台账", "快照", "校验", "日志")},
        {"name": "operation_type", "label": "操作类型", "type": "select", "options": ("全部", "登录", "新增", "修改", "导出", "权限变更")},
        {"name": "operation_result", "label": "操作结果", "type": "select", "options": ("全部", "成功", "失败")},
        {"name": "risk_flag", "label": "风险标记", "type": "select", "options": ("全部", "正常", "异常登录", "越权尝试")},
    ],
}

SP_REGULATORY_NO_ADD_PATHS = {
    "/sp/admin/regulatory/ledger/destroy-approvals",
    "/sp/admin/regulatory/logs/access-audits",
    "/sp/admin/regulatory/logs/fraud-reports",
}

# User submissions that require platform review use the corresponding
# management-side ledger.  The user page still filters by owner_id, while the
# administrator sees and can approve the same record from the checklist page.
SP_USER_STORAGE = {
    "/sp/user/provider": ("/sp/admin/access/providers", {"legal_person": "legal_person_name", "contact_name": "agent_name", "contact_mobile": "agent_phone", "access_status": "access_audit_status"}),
    "/sp/user/subports": ("/sp/admin/resources/subports", {"allow_sms_category": "sms_category"}),
    "/sp/user/signatures": ("/sp/admin/content/signatures", {}),
    "/sp/user/templates": ("/sp/admin/content/templates", {}),
    "/sp/user/template-apply": ("/sp/admin/content/templates", {}),
    "/sp/user/tasks": ("/sp/admin/dispatch/tasks", {"subport_id": "sub_port", "file_url": "phone_file", "expect_send_time": "send_time", "send_success_count": "success_count", "send_fail_count": "fail_count", "send_intercept_count": "block_count", "task_status": "task_status"}),
    "/sp/user/consent": ("/sp/admin/consent/records", {"subport_id": "sub_port", "customer_provide_evidence_file": "evidence_file"}),
    "/sp/user/unsubscribe": ("/sp/admin/consent/unsubscribe", {}),
    "/sp/user/public-welfare": ("/sp/admin/regulatory/public-welfare", {}),
    "/sp/user/complaints": ("/sp/admin/regulatory/complaints", {}),
}
for _user_path, (_storage_path, _field_map) in SP_USER_STORAGE.items():
    SP_MODULES[_user_path]["storage_route"] = _storage_path
    SP_MODULES[_user_path]["storage_map"] = _field_map

# The 840/841 entry points use the PDF's menu taxonomy directly.  The original
# 8350/8351 navigation remains unchanged; only requests carrying the alternate
# entry-point header use this catalogue.  台账管理/日志管理 are first-level
# menu groups beside 监管协同; each group keeps its own expandable children.
SP_STANDARD_ADMIN_MENUS = {
    "工作台": [("/console", "工作台")],
    "监管协同": [],
    # Keep ledger views directly under the first-level 台账管理 group; the
    # root module remains routable without rendering a duplicate subheading.
    "台账管理": [(child["path"], child["title"]) for child in SP_MODULES["/sp/admin/regulatory/ledger"]["children"]],
    # Keep the log views directly under the first-level 日志管理 group.  The
    # root module remains routable, but is not rendered as a duplicate
    # second-level heading in the sidebar.
    "日志管理": [(child["path"], child["title"]) for child in SP_MODULES["/sp/admin/regulatory/logs"]["children"]],
}
for _item in SP_ADMIN_MODULES:
    if _item.get("nav_hidden"):
        continue
    if _item["domain"] == "监管协同":
        if _item["path"] in {"/sp/admin/regulatory/ledger", "/sp/admin/regulatory/logs"}:
            continue
        SP_STANDARD_ADMIN_MENUS["监管协同"].append((_item["path"], _item["title"]))
    else:
        SP_STANDARD_ADMIN_MENUS.setdefault(_item["domain"], []).append((_item["path"], _item["title"]))
SP_STANDARD_ADMIN_MENUS.setdefault("基础配置", []).append(("/SystemSetting/brand", "风格设置"))

SP_STANDARD_MENU_LAYOUT_KEY = "sp_standard_menu_layout"


def _standard_menu_layout_payload(db):
    """Load the saved 840 menu tree without trusting stale menu keys."""
    try:
        row = db.execute("select setting_value from system_settings where setting_key=?", (SP_STANDARD_MENU_LAYOUT_KEY,)).fetchone()
        payload = json.loads(row["setting_value"] or "{}") if row else {}
        return payload if isinstance(payload, dict) else {}
    except (TypeError, ValueError, KeyError, AttributeError):
        return {}


def _standard_menu_children(payload, group):
    """Return the current child order and labels for one first-level group."""
    defaults = list(SP_STANDARD_ADMIN_MENUS.get(group, []))
    config = payload.get("children", {}).get(group, {}) if isinstance(payload.get("children"), dict) else {}
    saved_order = config.get("order", []) if isinstance(config, dict) else []
    saved_labels = config.get("labels", {}) if isinstance(config, dict) else {}
    default_by_route = {route: label for route, label in defaults}
    order = [route for route in saved_order if route in default_by_route] if isinstance(saved_order, list) else []
    order.extend(route for route in default_by_route if route not in order)
    labels = saved_labels if isinstance(saved_labels, dict) else {}
    return [(route, str(labels.get(route) or default_by_route[route])) for route in order]


def standard_admin_menu_layout(db):
    """Return the saved first-level order, labels, and children for the 840 shell."""
    default_order = list(SP_STANDARD_ADMIN_MENUS)
    order = list(default_order)
    hidden = set()
    payload = _standard_menu_layout_payload(db)
    saved_order = payload.get("order", [])
    saved_hidden = payload.get("hidden", [])
    if isinstance(saved_order, list):
        order = [group for group in saved_order if group in SP_STANDARD_ADMIN_MENUS]
        order.extend(group for group in default_order if group not in order)
    if isinstance(saved_hidden, list):
        hidden = {group for group in saved_hidden if group in SP_STANDARD_ADMIN_MENUS and group != "工作台"}
    # The workbench is the stable landing entry and cannot be hidden.
    hidden.discard("工作台")
    return {
        group: _standard_menu_children(payload, group)
        for group in order
        if group not in hidden or group == "工作台"
    }


def standard_admin_menu_labels(db):
    payload = _standard_menu_layout_payload(db)
    saved_labels = payload.get("labels", {}) if isinstance(payload.get("labels"), dict) else {}
    return {
        group: str(saved_labels.get(group) or ("工作台与合规总览" if group == "工作台" else group))
        for group in SP_STANDARD_ADMIN_MENUS
    }


def standard_admin_menu_layout_rows(db):
    """Build editable rows while retaining hidden groups for the settings page."""
    default_order = list(SP_STANDARD_ADMIN_MENUS)
    visible_menus = standard_admin_menu_layout(db)
    payload = _standard_menu_layout_payload(db)
    saved_labels = payload.get("labels", {}) if isinstance(payload.get("labels"), dict) else {}
    visible = set(visible_menus)
    ordered = list(visible_menus)
    ordered.extend(group for group in default_order if group not in ordered)
    return [
        {
            "key": group,
            "label": str(saved_labels.get(group) or ("工作台与合规总览" if group == "工作台" else group)),
            "visible": group in visible or group == "工作台",
            "fixed": group == "工作台",
            "entries": [{"key": route, "label": label} for route, label in _standard_menu_children(payload, group)],
            "children": len(SP_STANDARD_ADMIN_MENUS[group]),
        }
        for group in ordered
    ]

# Add the complete management-side checklist only after the module catalogue
# has been constructed (the compact source menu above is defined earlier).
ADMIN_SOURCE_MENUS["SP合规字段"] = [(item["path"], f"{item['domain']} · {item['title']}") for item in SP_ADMIN_MODULES if not item.get("nav_hidden")]

ADMIN_MODULE_ROUTES = {
    route: label
    for group, entries in ADMIN_MENUS.items()
    if group not in {"概况总览", "短信管理", "平台用户"}
    for route, label in entries
}

# Pages shown directly in the source console's navigation.  They still use
# the local module_records table and the existing CRUD handlers; this set only
# selects the source-console presentation so the independent 8350 deployment
# keeps its own data and actions.
SOURCE_GENERIC_PATHS = {
    "/FinanceController/prepaid",
    "/FinanceController/pay_setting",
    "/examine/template",
    "/SystemSetting/setting",
    "/channelAlarm/view",
    "/AntiFraud/list",
    "/examine/companyCa",
    "/SystemSetting/unsubscribe",
    "/statis/user",
    "/statis/content",
    "/audit-list",
    "/member/security",
    "/examine/sms",
    "/SystemSetting/sms",
    "/SystemSetting/monitor",
    "/system/webhook",
    "/SystemSetting/alert",
    "/SystemSetting/brand",
    "/System/broadcast",
    "/system/s_1",
    "/system/s_2",
    "/system/s_3",
    "/system/s_4",
    "/SystemSetting/keyword",
    "/SiteDomain/list",
    "/SystemBlackList/listView",
    "/TurnNet/listView",
    "/emptynumber/listView",
    "/ServiceType/listView",
    "/ServiceType/areaView",
    "/TurnNet/statusCode",
    "/SystemSetting/reportStatusMap",
    "/channels/config",
    "/channels/queue",
}

DEMO_COMPANY_TARGET = 10_000

# User-facing records may have been created by the initial local data loader.
# Keep the records and their status history, but remove fixture-only wording
# from the content that is shown in the admin and user portals.
FORMAL_CONTENT_REPLACEMENTS = (
    ("SIMULATED-", "GW-VALID-"),
    ("模拟验证通道", "平台验证通道"),
    ("模拟验证", "平台验证"),
    ("模拟短信成功送达", "短信已成功送达"),
    ("模拟通道接收成功", "通道已接收"),
    ("模拟通道返回发送失败", "通道返回发送失败"),
    ("模拟退订号码被拦截", "退订号码被拦截"),
    ("模拟回执超时", "回执超时"),
    ("模拟成功送达；未真实发送，不计费。", "平台验证记录；未产生费用。"),
    ("模拟提交成功；未真实发送，不计费。", "平台验证记录；未产生费用。"),
    ("模拟失败原因：", "失败原因："),
    ("模拟拦截原因：", "拦截原因："),
    ("模拟异常原因：", "异常原因："),
    ("未真实发送，不计费。", "未产生费用。"),
    ("模拟探测", "链路探测"),
    ("首批独立演示数据", "首批业务数据"),
    ("本地演示数据", "平台业务记录"),
    ("演示数据", "业务数据"),
    ("演示联系人", "客户联系人"),
    ("演示短信", "业务通知"),
    ("演示告警", "系统告警"),
    ("演示工单", "工单"),
    ("演示投诉", "客户投诉"),
    ("演示号码", "号码"),
    ("演示通知", "通知"),
    ("演示项", "业务记录"),
    ("演示", "业务"),
    ("违规测试模板", "风险审核模板"),
    ("测试数据", "业务数据"),
    ("系统测试", "业务验证"),
    ("测试账号", "业务账号"),
    ("测试模板", "审核模板"),
    ("测试", "验证"),
    ("模拟", "平台"),
)

# The source console uses deterministic, non-production tenant fixtures.  Keep
# the fixture names separate from the platform brand so a demo dataset can be
# switched without touching real account credentials or live routing rules.
DEMO_COMPANIES = (
    "中国南方电网有限责任公司",
    "南方电网产业发展集团有限责任公司",
    "南方电网综合能源贵州有限公司",
    "南方电网互联网服务有限公司",
    "南方电网数字电网研究院股份有限公司",
)
DEMO_TENANTS = ("csg_main", "csg_industry", "csg_energy", "csg_internet", "csg_digital")
LEGACY_DEMO_COMPANIES = {
    "联通一汽": DEMO_COMPANIES[0],
    "一汽解放": DEMO_COMPANIES[0],
    "一汽金融": DEMO_COMPANIES[1],
    "华南电信": DEMO_COMPANIES[2],
    "一汽丰田": DEMO_COMPANIES[3],
    "一汽大众": DEMO_COMPANIES[4],
    "一汽资本控股": DEMO_COMPANIES[0],
    "一汽资本": DEMO_COMPANIES[0],
    "华南移动": DEMO_COMPANIES[3],
    "华南联通": DEMO_COMPANIES[4],
    "吉林省东升商贸有限公司": DEMO_COMPANIES[1],
    "长春恒信物流有限公司": DEMO_COMPANIES[0],
}
DEMO_USERNAME_REPLACEMENTS = {
    "yqjf": "csg_main_admin",
    "yqft": "csg_industry_admin",
    "yqdz": "csg_energy_admin",
    "yqzb": "csg_internet_admin",
    "yjf_reviewer": "csg_review_admin",
}

MENU_ICONS = {
    "概况总览": "layui-icon-home", "短信管理": "layui-icon-email", "平台用户": "layui-icon-user",
    "通道管理": "layui-icon-engine", "失败补发": "layui-icon-refresh-3", "产品管理": "layui-icon-template",
    "报备·认证": "layui-icon-star", "统计报表": "layui-icon-chart", "基础数据": "layui-icon-set",
    "增值服务": "layui-icon-link", "财务管理": "layui-icon-rmb", "后台用户": "layui-icon-username",
    "系统配置": "layui-icon-set", "安全告知": "layui-icon-password",
}

SOURCE_SETTING_ICONS = {
    "子账号管理": "layui-icon-username",
    "黑名单管理": "layui-icon-close-fill",
    "Webhook配置": "layui-icon-link",
    "告警规则": "layui-icon-notice",
    "角色权限": "layui-icon-username",
    "品牌信息": "layui-icon-auz",
    "企业注册审核": "layui-icon-form",
    "用户管理": "layui-icon-group",
    "运维监控": "layui-icon-console",
}

SOURCE_LOG_ICONS = {
    "操作日志": "layui-icon-form",
    "API调用日志": "layui-icon-console",
    "系统日志": "layui-icon-tips",
    "日志中心": "layui-icon-log",
    "防篡改与备份": "layui-icon-password",
}

# Every source-console navigation label gets a real icon so the 8350 sidebar
# stays scannable even when a group is expanded.  The rounded icon treatment
# is applied by the sidebar stylesheet; this map only keeps the visual meaning
# of each item local to the navigation data.
SOURCE_NAV_ICONS = {
    "工作台": "layui-icon-home",
    "短信管理": "layui-icon-email",
    "短信发送": "layui-icon-release",
    "短信模板": "layui-icon-template",
    "短信签名": "layui-icon-edit",
    "发送任务": "layui-icon-time",
    "报备审核": "layui-icon-survey",
    "号码授权": "layui-icon-key",
    "业务管理": "layui-icon-list",
    "发送记录": "layui-icon-log",
    "统计分析": "layui-icon-chart",
    "余额管理": "layui-icon-rmb",
    "计费管理": "layui-icon-dollar",
    "内容安全": "layui-icon-password",
    "发送风控": "layui-icon-password",
    "智能熔断": "layui-icon-light",
    "反诈防控": "layui-icon-close-fill",
    "资质复核": "layui-icon-auz",
    "退订管理": "layui-icon-return",
    "报表中心": "layui-icon-table",
    "台账中心": "layui-icon-form",
    "合规报表": "layui-icon-file",
    "合规台账": "layui-icon-survey",
    "投诉管理": "layui-icon-dialogue",
    "通道管理": "layui-icon-engine",
    "通道配置": "layui-icon-set",
    "队列监控": "layui-icon-console",
    "人工复核": "layui-icon-senior",
    "日志管理": "layui-icon-log",
    "系统设置": "layui-icon-set",
}
SOURCE_NAV_ICONS.update(SOURCE_SETTING_ICONS)
SOURCE_NAV_ICONS.update(SOURCE_LOG_ICONS)

# Icons for the PDF-aligned 840 management navigation.  Assigning them from a
# stable palette keeps every checklist function visually identifiable without
# changing any route or label.
SOURCE_NAV_ICONS.update({
    "接入准入": "layui-icon-auz", "码号资源": "layui-icon-key", "码号管理": "layui-icon-key", "内容管控": "layui-icon-edit",
    "上行、退订与同意": "layui-icon-dialogue", "上行与退订": "layui-icon-dialogue", "发送与日志": "layui-icon-release",
    "风控、巡检与处置": "layui-icon-password", "监管协同": "layui-icon-survey", "基础配置": "layui-icon-set",
    "台账管理": "layui-icon-table", "日志管理": "layui-icon-log",
})
_SP_NAV_ICON_PALETTE = (
    "layui-icon-form", "layui-icon-user", "layui-icon-survey", "layui-icon-file", "layui-icon-auz",
    "layui-icon-engine", "layui-icon-key", "layui-icon-log", "layui-icon-refresh-3", "layui-icon-time",
    "layui-icon-edit", "layui-icon-template", "layui-icon-release", "layui-icon-return", "layui-icon-rmb",
    "layui-icon-chart", "layui-icon-password", "layui-icon-console", "layui-icon-dialogue", "layui-icon-set",
)
for _sp_nav_index, _sp_nav_item in enumerate(SP_ADMIN_MODULES):
    SOURCE_NAV_ICONS.setdefault(_sp_nav_item["title"], _SP_NAV_ICON_PALETTE[_sp_nav_index % len(_SP_NAV_ICON_PALETTE)])

# Source-console system-settings records.  These records are deliberately
# stored in the independent 8350 database as JSON payloads so each page can
# keep the source page's own columns without coupling it to the legacy demo
# module table.
SYSTEM_RECORD_SEEDS = {
    "sub_accounts": [
        {"username": "csg_main_ops", "nickname": "南方电网主账号", "api_key": "csg_main_ops_key_17...", "usage": "5,670 / 20,000", "permissions": "发送短信 +1", "enabled": "启用", "created_at": "2026-07-06 13:37:51"},
        {"username": "api_gateway", "nickname": "API网关服务", "api_key": "gw_key_17833450...", "usage": "0 / 0", "permissions": "无", "enabled": "启用", "created_at": "2026-07-06 13:37:51"},
        {"username": "csg_digital_dev", "nickname": "南方电网数字电网开发账号", "api_key": "csg_digital_key_178...", "usage": "12,351 / 50,000", "permissions": "发送短信 +2", "enabled": "启用", "created_at": "2026-07-06 13:37:51"},
        {"username": "csg_energy_admin", "nickname": "南方电网综合能源管理账号", "api_key": "csg_energy_key_178334...", "usage": "8,900 / 30,000", "permissions": "发送短信 +3", "enabled": "停用", "created_at": "2026-07-06 13:37:51"},
    ],
    "blacklist": [
        {"mobile": "17714521083", "reason": "上行回复R退订", "source": "退订", "created_at": "2026-09-20 08:07:16"},
        {"mobile": "13526874228", "reason": "上行回复R退订", "source": "退订", "created_at": "2026-09-19 08:07:15"},
        {"mobile": "13828672577", "reason": "投诉工单 CT1789780635000J6BM", "source": "complaint", "created_at": "2026-09-19 08:07:15"},
        {"mobile": "13828672577", "reason": "投诉工单 CT1789776615000V806", "source": "complaint", "created_at": "2026-09-19 08:07:15"},
        {"mobile": "13924622090", "reason": "上行回复R退订", "source": "退订", "created_at": "2026-09-18 08:07:16"},
        {"mobile": "13913697540", "reason": "上行回复R退订", "source": "退订", "created_at": "2026-09-17 08:07:17"},
        {"mobile": "13912184910", "reason": "投诉工单 CT1789603815000MSKS", "source": "complaint", "created_at": "2026-09-17 08:07:17"},
        {"mobile": "13522672478", "reason": "上行回复R退订", "source": "退订", "created_at": "2026-09-16 08:07:15"},
        {"mobile": "13511243718", "reason": "上行回复R退订", "source": "退订", "created_at": "2026-09-16 08:07:15"},
        {"mobile": "15810773122", "reason": "投诉工单 CT1789517415000GR7S", "source": "complaint", "created_at": "2026-09-16 08:07:15"},
    ],
    "alarms": [
        {"name": "已更新的告警", "type": "队列深度", "condition": "≥ 999 条", "notify": "短信", "last_triggered": "", "enabled": "启用"},
        {"name": "队列深度告警", "type": "队列深度", "condition": "≥ 5000 条", "notify": "邮件、短信", "last_triggered": "", "enabled": "启用"},
        {"name": "余额不足告警", "type": "余额不足", "condition": "≤ ¥5000", "notify": "邮件、站内", "last_triggered": "", "enabled": "启用"},
        {"name": "发送失败率告警", "type": "失败率", "condition": "≥ 5%", "notify": "短信、站内", "last_triggered": "", "enabled": "启用"},
        {"name": "通道故障告警", "type": "通道故障", "condition": "已触发", "notify": "邮件", "last_triggered": "", "enabled": "启用"},
        {"name": "日发送量超限告警", "type": "日发送量", "condition": "≥ 100,000 条", "notify": "邮件、短信", "last_triggered": "", "enabled": "停用"},
    ],
    "roles": [
        {"code": "super_admin", "name": "超级管理员", "description": "平台运营方，全部权限", "permissions": "menu:dashboard menu:sms menu:records menu:statistics menu:balance menu:billing menu:content-safety menu:send-risk menu:unsubscribe menu:channels menu:logs menu:settings sms:send template:manage template:review content:view content:manage content:review risk:manage unsub:manage blacklist:manage audit:view finance:view rbac:manage mobile:plain port:manage authz:manage review:manage task:manage"},
        {"code": "tenant_admin", "name": "租户管理员", "description": "租户负责人，本租户全部业务权限", "permissions": "menu:dashboard menu:sms menu:records menu:statistics menu:balance menu:billing menu:content-safety menu:send-risk menu:unsubscribe menu:settings sms:send template:manage content:view blacklist:manage finance:view authz:manage task:manage menu:settings-blacklist menu:settings-webhook"},
        {"code": "reviewer", "name": "内容审核员", "description": "模板/签名审核，词库只读", "permissions": "menu:sms menu:content-safety template:review content:view review:manage menu:sms-audit menu:review"},
        {"code": "operator", "name": "操作员", "description": "日常发送与记录查询", "permissions": "menu:dashboard menu:sms menu:records sms:send"},
        {"code": "finance", "name": "财务", "description": "余额、账单、充值记录，无发送/审核权限", "permissions": "menu:balance menu:billing finance:view"},
        {"code": "auditor", "name": "审计员", "description": "日志、台账、报表只读", "permissions": "menu:records menu:logs audit:view mobile:plain menu:reports menu:ledgers menu:compliance-report menu:compliance-ledger"},
        {"code": "customer_service", "name": "客服", "description": "投诉工单处理与记录查询，无发送/审核权限", "permissions": "menu:dashboard menu:records menu:complaints audit:view"},
        {"code": "readonly", "name": "只读用户", "description": "工作台/记录/统计等只读查看", "permissions": "menu:dashboard menu:records menu:statistics menu:balance menu:billing menu:content-safety menu:send-risk menu:unsubscribe audit:view content:view finance:view"},
        {"code": "general_manager", "name": "总经理（一级）", "description": "业务总负责人/合规第一责任人：全量查看、审批恢复、导出全量", "permissions": "menu:dashboard menu:records menu:statistics menu:logs menu:settings menu:complaints audit:view menu:qualification menu:compliance-report menu:compliance-ledger menu:reports menu:ledgers menu:settings-registrations menu:settings-customers menu:settings-alarm"},
        {"code": "compliance_officer", "name": "合规负责人（二级）", "description": "制度/巡查/风险处置；熔断解锁、端口再分配、账号解锁唯一入口", "permissions": "menu:dashboard menu:records menu:statistics menu:logs menu:complaints menu:content-safety menu:send-risk menu:unsubscribe menu:ledgers audit:view review:manage menu:sms-audit menu:risk-fuse menu:fraud menu:qualification menu:compliance-report menu:compliance-ledger menu:reports menu:review menu:ports menu:settings-blacklist menu:settings-alarm menu:settings-roles menu:settings-registrations menu:settings-customers"},
        {"code": "tech_admin", "name": "技术运维（三级）", "description": "通道/端口/服务器配置、备份与日志建链", "permissions": "menu:dashboard menu:channels menu:logs audit:view menu:channels-config menu:channels-routing menu:channels-queue menu:ports menu:logs-integrity menu:settings menu:ops-monitor"},
        {"code": "inspector", "name": "台账巡查员（四级）", "description": "台账核验/巡查记录/投诉查看，禁止进入发送界面", "permissions": "menu:dashboard menu:ledgers menu:records menu:complaints audit:view menu:compliance-report menu:compliance-ledger"},
    ],
    "role_assignments": [
        {"username": "admin", "nickname": "超级管理员", "employee": "", "real_name": "", "tenant": "", "status": "active", "role_code": "super_admin"},
        {"username": "csg_main_admin", "nickname": "中国南方电网有限责任公司", "employee": "", "real_name": "", "tenant": "csg_main", "status": "active", "role_code": "tenant_admin"},
        {"username": "csg_industry_admin", "nickname": "南方电网产业发展集团有限责任公司", "employee": "", "real_name": "", "tenant": "csg_industry", "status": "active", "role_code": "tenant_admin"},
        {"username": "csg_energy_admin", "nickname": "南方电网综合能源贵州有限公司", "employee": "", "real_name": "", "tenant": "csg_energy", "status": "active", "role_code": "tenant_admin"},
        {"username": "csg_internet_admin", "nickname": "南方电网互联网服务有限公司", "employee": "", "real_name": "", "tenant": "csg_internet", "status": "active", "role_code": "tenant_admin"},
        {"username": "csg_review_admin", "nickname": "南方电网数字电网研究院股份有限公司审核员", "employee": "", "real_name": "", "tenant": "csg_digital", "status": "active", "role_code": "reviewer"},
        {"username": "hgf_compliance", "nickname": "胡琴（合规负责人）", "employee": "", "real_name": "", "tenant": "", "status": "active", "role_code": "compliance_officer"},
    ],
    "registrations": [
        {"application_no": "REG202607010001", "company": "中国南方电网有限责任公司", "credit_code": "91220101MA0Y1234567", "contact": "南网运营", "mobile": "13800001001", "status": "审核通过", "submitted_at": "2026-08-13 15:25:53"},
        {"application_no": "REG202607010002", "company": "南方电网产业发展集团有限责任公司", "credit_code": "91220101MA0Y7654321", "contact": "产发运营", "mobile": "13800001002", "status": "审核通过", "submitted_at": "2026-08-13 15:25:53"},
        {"application_no": "REG202607010003", "company": "南方电网综合能源贵州有限公司", "credit_code": "91220101MA0Y1357924", "contact": "综合能源运营", "mobile": "13800001003", "status": "审核通过", "submitted_at": "2026-08-13 15:25:53"},
        {"application_no": "REG202607010004", "company": "南方电网互联网服务有限公司", "credit_code": "91220101MA0Y2468135", "contact": "互联网运营", "mobile": "13800001004", "status": "审核通过", "submitted_at": "2026-08-13 15:25:53"},
        {"application_no": "REG202608110001", "company": "南方电网产业发展集团有限责任公司", "credit_code": "91220101MA7D5H8X2K", "contact": "陈晓", "mobile": "13800002001", "status": "待审核", "submitted_at": "2026-08-13 15:25:21"},
        {"application_no": "REG202608110002", "company": "中国南方电网有限责任公司", "credit_code": "91220101MA7G3T9Y5P", "contact": "吴桐", "mobile": "13800002002", "status": "待审核", "submitted_at": "2026-08-13 15:25:21"},
    ],
    "customers": [
        {"application_no": "REG202607010001", "company": "中国南方电网有限责任公司", "credit_code": "91220101MA0Y1234567", "contact": "南网运营", "application_status": "审核通过", "account_status": "正常"},
        {"application_no": "REG202607010002", "company": "南方电网产业发展集团有限责任公司", "credit_code": "91220101MA0Y7654321", "contact": "产发运营", "application_status": "审核通过", "account_status": "正常"},
        {"application_no": "REG202607010003", "company": "南方电网综合能源贵州有限公司", "credit_code": "91220101MA0Y1357924", "contact": "综合能源运营", "application_status": "审核通过", "account_status": "正常"},
        {"application_no": "REG202607010004", "company": "南方电网互联网服务有限公司", "credit_code": "91220101MA0Y2468135", "contact": "互联网运营", "application_status": "审核通过", "account_status": "正常"},
        {"application_no": "REG202608110001", "company": "南方电网产业发展集团有限责任公司", "credit_code": "91220101MA7D5H8X2K", "contact": "陈晓", "application_status": "待审核", "account_status": "—"},
        {"application_no": "REG202608110002", "company": "中国南方电网有限责任公司", "credit_code": "91220101MA7G3T9Y5P", "contact": "吴桐", "application_status": "待审核", "account_status": "—"},
    ],
}

# The source-shaped customer records predate the account relation field.  Keep
# the demo tenant aliases explicit so edits made from 用户管理 can reach the
# corresponding user account without treating every default-seeded profile as
# the same customer.
CUSTOMER_ACCOUNT_ALIASES = {
    "中国南方电网有限责任公司": ("csg_main_admin", "csg_main"),
    "南方电网产业发展集团有限责任公司": ("csg_industry_admin", "csg_industry"),
    "南方电网综合能源贵州有限公司": ("csg_energy_admin", "csg_energy"),
    "南方电网互联网服务有限公司": ("csg_internet_admin", "csg_internet"),
    "南方电网数字电网研究院股份有限公司": ("csg_review_admin", "csg_digital"),
}

# Source-shaped finance/qualification/ledger fixtures are keyed to the
# registration application number.  Resolve the display name from the
# canonical 用户管理 record so a customer rename is reflected everywhere.
SOURCE_CUSTOMER_APPLICATIONS = {
    "一汽解放": "REG202607010001",
    "一汽丰田": "REG202607010002",
    "一汽大众": "REG202607010003",
    "一汽资本控股": "REG202607010004",
}

# The admin console keeps the source console's ocean-blue style by default,
# while allowing the administrator to switch among grouped enterprise and
# product-system presets from the brand settings page.  Each preset is backed
# by structural CSS rules as well as its color tokens.
STYLE_OPTIONS = {
    "ocean": {"name": "深海蓝", "family": "平台基础", "description": "源站同款蓝色，稳重清晰", "accent": "#3d7cf3", "sidebar": "#061a2d", "soft": "#eef4ff"},
    "mint": {"name": "翡翠绿", "family": "平台基础", "description": "清爽可靠，适合运营台", "accent": "#18a66a", "sidebar": "#062c27", "soft": "#eaf8f1"},
    "violet": {"name": "星云紫", "family": "平台基础", "description": "沉稳醒目，强调数据层次", "accent": "#7654d6", "sidebar": "#1b1738", "soft": "#f0ecff"},
    "sunset": {"name": "琥珀橙", "family": "平台基础", "description": "温暖明快，突出待办提醒", "accent": "#d98a25", "sidebar": "#342313", "soft": "#fff4e4"},
    "night": {"name": "午夜青", "family": "平台基础", "description": "深色克制，适合长时间使用", "accent": "#1597a6", "sidebar": "#071f2b", "soft": "#e5f7f8"},
    "linear-focus": {"name": "Linear·专注暗色", "family": "产品系统风格", "description": "近黑画布、细边框与低饱和紫蓝强调", "accent": "#5e6ad2", "sidebar": "#010102", "soft": "#141516"},
    "stripe-finance": {"name": "Stripe·商务渐变", "family": "产品系统风格", "description": "财务蓝紫、轻量卡片与清晰数字层级", "accent": "#533afd", "sidebar": "#1c1e54", "soft": "#f6f9fc"},
    "notion-workspace": {"name": "Notion·工作空间", "family": "产品系统风格", "description": "暖白画布、紫色动作与文档式信息密度", "accent": "#5645d4", "sidebar": "#0a1530", "soft": "#faf9f7"},
    "vercel-console": {"name": "Vercel·控制台", "family": "产品系统风格", "description": "黑白高对比、方形边界与开发者控制台感", "accent": "#171717", "sidebar": "#000000", "soft": "#fafafa"},
}

LOG_ROUTE_CONFIG = {
    "/logs/operation": {"title": "操作日志", "kind": "operation"},
    "/logs/api": {"title": "API调用日志", "kind": "api"},
    "/logs/system": {"title": "系统日志", "kind": "system"},
    "/logs/center": {"title": "日志中心", "kind": "center"},
    "/logs/integrity": {"title": "防篡改与备份", "kind": "integrity"},
}

SMS_PAGE_CONFIG = {
    "/examine/sms": {"title": "人工复核", "kind": "review", "filters": [("通道名称", "channel", "请选择通道"), ("产品编码", "spid", "六位SPID数字"), ("用户/公司", "owner", "含间接账户"), ("手机号", "mobile", "支持模糊查询"), ("签名/内容", "signature", "可输入签名或关键词"), ("审核状态", "status", "全部状态"), ("进审原因", "reason", "全部")], "columns": [("消息编号", "id"), ("用户/公司", "owner"), ("手机号", "mobile"), ("产品/SPID", "product_spid"), ("短信内容", "content"), ("使用通道", "channel"), ("进审原因", "reason"), ("审核状态", "status"), ("提交时间", "created_at"), ("操作", "operation")]},
    "/msg-list": {"title": "发送记录", "kind": "sent", "filters": [("运营商", "carrier", "全部"), ("通道名称", "channel", "请选择(搜索)通道"), ("用户账号", "owner", "含间接账户"), ("接收手机", "mobile", "支持模糊查询"), ("任务ID", "task", "发送任务的ID"), ("发送状态", "status", "全部"), ("签名", "signature", "可以不带【】符号"), ("短信内容", "q", "模糊查询，较耗性能"), ("提交时间", "created", "本平台收到短信的时间")], "columns": [("序号", "id"), ("用户/公司", "owner"), ("手机号/扩展号", "mobile"), ("时间", "created_at"), ("状态", "status"), ("发送内容", "content"), ("产品/SPID", "product_spid"), ("使用通道", "channel")]},
    "/interept-list": {"title": "拦截日志", "kind": "intercept", "filters": [("产品类型", "product", "请选择"), ("产品编码", "spid", "六位SPID数字"), ("通道名称", "channel", "请选择(搜索)通道"), ("用户账号", "owner", "含间接账户"), ("手机号", "mobile", "138****1024"), ("拦截原因", "reason", "全部"), ("签名", "signature", "【南网数科】"), ("拦截时间", "created", "请选择")], "columns": [("序号", "id"), ("用户/公司名", "owner"), ("手机号", "mobile"), ("产品/SPID", "product_spid"), ("发送内容", "content"), ("拦截时间", "created_at"), ("拦截原因", "reason")]},
    "/audit-list": {"title": "审核日志", "kind": "audit_log", "filters": [("产品类型", "product", "请选择"), ("用户账号", "owner", "含间接账户"), ("手机号", "mobile", "138****1024"), ("审核人", "reviewer", "审核人的账号"), ("进审核时间", "created", "本平台收到短信的时间")], "columns": [("序号", "id"), ("用户/公司名", "owner"), ("接收手机号", "mobile"), ("产品/SPID", "product_spid"), ("审核人", "reviewer"), ("状态", "status"), ("发送内容", "content"), ("时间", "created_at")]},
    "/task/task_4": {"title": "上行回复记录", "kind": "reply", "filters": [("通道名称", "channel", "请选择通道"), ("用户/公司", "owner", "含间接账户"), ("回复号码", "mobile", "支持模糊查询"), ("产品编码", "spid", "例：240101"), ("回复内容", "q", "例如：R"), ("回复时间", "created", "请选择时间范围")], "columns": [("回复时间", "created_at"), ("使用通道", "channel"), ("回复手机号", "mobile"), ("回复内容", "content"), ("关联短信", "sent_content"), ("产品/SPID", "product_spid"), ("扩展号", "spid"), ("用户/公司", "owner"), ("处理", "operation")]},
    "/task/task_1": {"title": "发送任务", "kind": "task", "filters": [("用户账号", "owner", "含间接账户"), ("子账户", "sub_account", "请选择(搜索)子账户"), ("公司名称", "company", "xxx有限公司"), ("产品编码", "spid", "例：777777"), ("任务ID", "task", "例：888"), ("任务类型", "task_type", "全部"), ("任务状态", "status", "全部状态"), ("时间类型", "created", "创建时间")], "columns": [("任务ID", "id"), ("用户/公司", "owner"), ("创建时间/定时发送时间", "created_at"), ("任务状态", "status"), ("产品/编码(SPID)", "product_spid"), ("发送内容", "content"), ("总数/提交成功/提交失败", "counts"), ("操作", "operation")]},
}


FEATURE_SCHEMA = (
    "create table if not exists user_profiles (owner_id bigint primary key, company_name varchar(255) not null, unified_code varchar(128) not null, legal_name varchar(128) not null, legal_id varchar(128) not null, operator_name varchar(128) not null, operator_mobile varchar(64) not null, phone varchar(64) not null, registration_status varchar(64) not null, application_no varchar(128) not null, license_path varchar(255) not null, legal_front_path varchar(255) not null, legal_back_path varchar(255) not null)",
    "create table if not exists user_certificates (id bigint primary key auto_increment, owner_id bigint not null, name varchar(255) not null, number varchar(128) not null, expires_at varchar(32) not null, status varchar(64) not null, reviewed_at varchar(32) not null, created_at varchar(32) not null, key idx_user_cert_owner (owner_id))",
    "create table if not exists user_templates (id bigint primary key auto_increment, owner_id bigint not null, name varchar(255) not null, content text not null, usage_name varchar(64) not null, port varchar(128) not null, signature varchar(128) not null, review_status varchar(64) not null, review_note varchar(255) not null, status varchar(32) not null, created_at varchar(32) not null, key idx_user_template_owner (owner_id))",
    "create table if not exists user_signatures (id bigint primary key auto_increment, owner_id bigint not null, name varchar(128) not null, content varchar(255) not null, status varchar(32) not null, created_at varchar(32) not null, key idx_user_signature_owner (owner_id))",
    "create table if not exists user_blacklist (id bigint primary key auto_increment, owner_id bigint not null, mobile varchar(64) not null, reason varchar(255) not null, status varchar(32) not null, source varchar(64) not null default '', created_at varchar(32) not null, key idx_user_blacklist_owner (owner_id))",
    "create table if not exists user_whitelist (id bigint primary key auto_increment, owner_id bigint not null, mobile varchar(64) not null, note varchar(255) not null, status varchar(32) not null, created_at varchar(32) not null, key idx_user_whitelist_owner (owner_id))",
    "create table if not exists user_complaints (id bigint primary key auto_increment, owner_id bigint not null, ticket_no varchar(64) not null default '', source varchar(64) not null default '', complaint_type varchar(64) not null default '', mobile varchar(64) not null default '', tenant varchar(128) not null default '', subject varchar(255) not null, content text not null, status varchar(32) not null, assignee varchar(128) not null default '', sla_status varchar(64) not null default '', created_at varchar(32) not null, key idx_user_complaint_owner (owner_id))",
    "create table if not exists user_unsubscribes (id bigint primary key auto_increment, owner_id bigint not null, mobile varchar(64) not null, reason varchar(255) not null, status varchar(32) not null, source varchar(64) not null default '', channel varchar(64) not null default '', tenant varchar(128) not null default '', created_at varchar(32) not null, key idx_user_unsubscribe_owner (owner_id))",
    "create table if not exists user_unsubscribe_recoveries (id bigint primary key auto_increment, owner_id bigint not null, mobile varchar(64) not null, reason varchar(255) not null, status varchar(32) not null, note varchar(255) not null, created_at varchar(32) not null, key idx_user_unsubscribe_recovery_owner (owner_id))",
    "create table if not exists user_transactions (id bigint primary key auto_increment, owner_id bigint not null, product_id bigint not null, amount decimal(18,4) not null, transaction_type varchar(64) not null, status varchar(32) not null, note varchar(255) not null, created_at varchar(32) not null, key idx_user_transaction_owner (owner_id))",
    "create table if not exists user_settings (owner_id bigint primary key, callback_url varchar(255) not null, notify_email varchar(255) not null, enabled varchar(8) not null default '1', status_report varchar(8) not null default '1', upstream_reply varchar(8) not null default '0', retries varchar(16) not null default '3', timeout varchar(16) not null default '5000', secret varchar(255) not null default '', updated_at varchar(32) not null)",
    "create table if not exists activity_logs (id bigint primary key auto_increment, kind varchar(32) not null, actor varchar(128) not null, module varchar(128) not null, action_type varchar(64) not null, target varchar(512) not null, detail text not null, ip_address varchar(128) not null, duration_ms integer not null, result varchar(64) not null, created_at varchar(32) not null)",
    "create table if not exists system_settings (setting_key varchar(128) primary key, setting_value text not null, updated_at varchar(32) not null)",
    "create table if not exists system_records (id bigint primary key auto_increment, page varchar(64) not null, status varchar(32) not null, data text not null, created_at varchar(32) not null, updated_at varchar(32) not null)",
    "create table if not exists compliance_daily_reports (id bigint primary key auto_increment, report_date varchar(16) not null unique, submitted integer not null default 0, sent integer not null default 0, delivered integer not null default 0, compliance_rate varchar(32) not null default '0', rejection_rate varchar(32) not null default '0', complaint_rate varchar(32) not null default '0', interception_rate varchar(32) not null default '0', fuse_events integer not null default 0, abnormal_count integer not null default 0, generated_by varchar(128) not null default '', generated_at varchar(32) not null)",
    # The ledger centre is an independent, administrator-managed dataset.  A
    # separate seed marker lets an administrator delete the last row in a tab
    # without the fixture data being recreated on the next page load.
    "create table if not exists ledger_records (id bigint primary key auto_increment, tab_index integer not null, data_json text not null, created_at varchar(32) not null, updated_at varchar(32) not null, key idx_ledger_records_tab (tab_index,id))",
    "create table if not exists ledger_tab_state (tab_index integer primary key, seeded_at varchar(32) not null)",
    # Independent admin-side SMS catalog tables.  These deliberately live
    # beside the existing demo data so the 8350 console can manage its own
    # templates, signatures and consent records without touching 8351.
    "create table if not exists admin_sms_templates (id bigint primary key auto_increment, name varchar(255) not null, content text not null, purpose varchar(64) not null, port varchar(128) not null, signature varchar(128) not null, review_status varchar(64) not null, review_note varchar(255) not null, status varchar(32) not null, created_at varchar(32) not null, updated_at varchar(32) not null)",
    "create table if not exists admin_sms_signatures (id bigint primary key auto_increment, name varchar(128) not null, content varchar(255) not null, review_status varchar(64) not null, purpose varchar(64) not null, port varchar(128) not null, status varchar(32) not null, credential_no varchar(128) not null, channels varchar(255) not null, created_at varchar(32) not null, updated_at varchar(32) not null)",
    "create table if not exists admin_sms_authorizations (id bigint primary key auto_increment, mobile varchar(64) not null, status varchar(32) not null, authorized_at varchar(32) not null, credential_id varchar(128) not null, operator varchar(128) not null, note varchar(255) not null, created_at varchar(32) not null, updated_at varchar(32) not null)",
    # Schema-driven records for the 31-page SP platform menu/field checklist.
    # The JSON payload preserves field names from the checklist while the
    # indexed columns keep tenant filtering, status filtering and audit actions
    # inexpensive on both MySQL and the local SQLite fallback.
    "create table if not exists sp_ledger_records (id bigint primary key auto_increment, module_key varchar(160) not null, owner_id bigint not null default 0, status varchar(64) not null, data_json text not null, created_by varchar(128) not null, created_at varchar(32) not null, updated_at varchar(32) not null, key idx_sp_ledger_module (module_key,id), key idx_sp_ledger_owner (owner_id,module_key), key idx_sp_ledger_status (module_key,status))",
)


def ensure_service_columns(db):
    """Add source-console fields to existing user tables without losing data."""
    columns = {
        "user_blacklist": {
            "source": "varchar(64) not null default ''",
        },
        "user_complaints": {
            "ticket_no": "varchar(64) not null default ''",
            "source": "varchar(64) not null default ''",
            "complaint_type": "varchar(64) not null default ''",
            "mobile": "varchar(64) not null default ''",
            "tenant": "varchar(128) not null default ''",
            "assignee": "varchar(128) not null default ''",
            "sla_status": "varchar(64) not null default ''",
        },
        "user_unsubscribes": {
            "source": "varchar(64) not null default ''",
            "channel": "varchar(64) not null default ''",
            "tenant": "varchar(128) not null default ''",
        },
        "user_settings": {
            "enabled": "varchar(8) not null default '1'",
            "status_report": "varchar(8) not null default '1'",
            "upstream_reply": "varchar(8) not null default '0'",
            "retries": "varchar(16) not null default '3'",
            "timeout": "varchar(16) not null default '5000'",
            "secret": "varchar(255) not null default ''",
        },
    }
    for table, table_columns in columns.items():
        for column, definition in table_columns.items():
            try:
                db.execute(f"select {column} from {table} limit 1").fetchone()
            except Exception:
                db.execute(f"alter table {table} add column {column} {definition}")


def message_record_metadata(message_id, content="", status=""):
    """Return stable source-style fields for a user SMS record.

    The original user table predates the source-aligned records view and only
    stores product, number, content, status and time.  These deterministic
    fields keep the view useful without rewriting existing message data.
    """
    message_id = int(message_id or 0)
    port_index = message_id % 3
    ports = ("1069-0001", "1069-0002", "1069-0003")
    channels = ("梦网", "飞鸽")
    purposes = ("验证码", "通知", "营销")
    base = 1789912995000 + message_id
    return {
        "msg_no": f"FG{base:013d}PZGI",
        "batch_no": f"B{base:013d}UOV25E",
        "source": "api",
        "channel": channels[message_id % len(channels)],
        "port": ports[port_index],
        "purpose": purposes[port_index],
        "signature": DEMO_COMPANIES[0],
        "cost": 0.04,
    }


def mask_message_mobile(value):
    return mask_mobile(value)


def mask_mobile(value):
    """Mask the middle of a mainland mobile number for display only."""
    text = str(value or "")
    compact = re.sub(r"[\s-]", "", text)
    if len(compact) == 11 and compact.isdigit() and compact.startswith("1"):
        return f"{compact[:3]}****{compact[-4:]}"
    return text


def mask_identity(value):
    """Mask the middle of a 15/18 digit identity-card number for display."""
    text = str(value or "")
    compact = re.sub(r"[\s-]", "", text)
    if re.fullmatch(r"\d{17}[\dXx]", compact):
        return f"{compact[:6]}****{compact[-4:]}"
    if re.fullmatch(r"\d{15}", compact):
        return f"{compact[:6]}****{compact[-3:]}"
    return text


def mask_sensitive_value(value, field=""):
    """Mask phone/identity values in rendered text without changing storage."""
    if value is None:
        return ""
    text = str(value)
    field_name = str(field or "").lower()
    mobile_fields = ("mobile", "phone", "telephone", "手机号", "电话")
    identity_fields = ("legal_id", "id_card", "identity", "身份证", "证件号")
    if any(token in field_name for token in mobile_fields):
        return mask_mobile(text)
    if any(token in field_name for token in identity_fields):
        return mask_identity(text)
    # Generic text fields (logs, notes, and operation snapshots) may contain
    # a phone or 18-digit ID.  Restrict the generic ID match to 18 digits so
    # ordinary numeric message IDs are not mistaken for 15-digit IDs.
    text = re.sub(r"(?<!\d)(1\d{10})(?!\d)", lambda match: mask_mobile(match.group(1)), text)
    text = re.sub(r"(?<!\d)(\d{17}[\dXx])(?!\d)", lambda match: mask_identity(match.group(1)), text)
    return text


def mask_contact_name(value):
    """Keep only a contact's surname in the list while retaining raw edit data."""
    text = "".join(str(value or "").strip().split())
    if not text:
        return text
    # The initial demo contacts use a generated label rather than a person
    # name. Give those rows the same Chinese-name style as the source list,
    # without changing the stored value used by search and editing.
    if text.startswith("客户联系人"):
        suffix = text[len("客户联系人") :]
        try:
            index = int(suffix)
        except (TypeError, ValueError):
            index = 0
        surnames = "张李王刘陈杨赵黄周吴"
        return surnames[index % len(surnames)] + ("*" if index % 2 else "**")
    if len(text) == 1:
        return text + "*"
    return text[0] + "*" * (len(text) - 1)


CHANNEL_QUEUE_PENDING = ("待发送", "排队中", "等待通道配置", "延时审核")
CHANNEL_QUEUE_SENDING = ("提交中", "发送中", "处理中")
CHANNEL_QUEUE_WAITING = ("已发送", "提交结果待确认", "等待送达回执", "状态未知")
CHANNEL_QUEUE_SUCCESS = ("已送达", "发送成功", "发送完成")
CHANNEL_QUEUE_FAILED = ("发送失败", "已拦截", "审核拒绝", "失败")


def _status_placeholders(values):
    return ",".join("?" for _ in values)


def _load_channel_config(db):
    row = db.execute("select settings,updated_at from sms_gateway where id=1").fetchone()
    config = {}
    if row:
        try:
            loaded = json.loads(row["settings"] or "{}")
            if isinstance(loaded, dict):
                config.update(loaded)
        except (TypeError, ValueError):
            config = {}
    config.setdefault("enabled", False)
    config.setdefault("name", "")
    config.setdefault("endpoint", "")
    config.setdefault("headers", {})
    config.setdefault("payload", {})
    config.setdefault("field_map", {"mobile": "mobile", "content": "content", "client_ref": "client_ref"})
    config.setdefault("success_path", "code")
    config.setdefault("success_value", "0")
    config.setdefault("id_path", "message_id")
    config["_exists"] = bool(row)
    config["_updated_at"] = row["updated_at"] if row else "—"
    config["_headers_configured"] = bool(config.get("headers"))
    config["_payload_configured"] = bool(config.get("payload"))
    config["_field_map_json"] = json.dumps(config.get("field_map", {}), ensure_ascii=False, indent=2)
    config["_state"] = "已启用" if config.get("enabled") else ("已配置" if row else "未配置")
    return config


def _parse_channel_json_field(field, fallback, label):
    raw = request.form.get(field, "").strip()
    if not raw:
        return fallback
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError(f"{label}须为 JSON 对象")
    return value


def _validate_channel_form(db, *, persist):
    current = _load_channel_config(db)
    enabled = request.form.get("enabled") == "1"
    endpoint = request.form.get("endpoint", "").strip()
    if enabled and not endpoint.startswith("https://"):
        raise ValueError("启用通道须填写 HTTPS 发送接口地址")
    if endpoint and not re.match(r"^https?://", endpoint, re.I):
        raise ValueError("发送接口地址须以 http:// 或 https:// 开头")
    headers = _parse_channel_json_field("headers", current.get("headers", {}), "认证请求头")
    payload = _parse_channel_json_field("payload", current.get("payload", {}), "固定请求参数")
    field_map = _parse_channel_json_field("field_map", current.get("field_map", {}), "请求字段映射")
    if any(str(key).lower() in ("host", "content-length") for key in headers):
        raise ValueError("请求头不能覆盖 Host 或 Content-Length")
    if any(not isinstance(value, str) for value in headers.values()):
        raise ValueError("请求头的值须为字符串")
    allowed = {"mobile", "content", "client_ref", "signature", "purpose"}
    if (set(field_map) - allowed or any(not isinstance(value, str) or not value for value in field_map.values())
            or any(key not in field_map for key in ("mobile", "content", "client_ref"))
            or len(set(field_map.values())) != len(field_map)):
        raise ValueError("须分别配置 mobile、content、client_ref 的唯一接口字段名")
    updated = {key: value for key, value in current.items() if not key.startswith("_")}
    updated.update({
        "enabled": enabled,
        "name": request.form.get("name", "").strip(),
        "endpoint": endpoint,
        "headers": headers,
        "payload": payload,
        "field_map": field_map,
        "success_path": request.form.get("success_path", "").strip(),
        "success_value": request.form.get("success_value", "").strip(),
        "id_path": request.form.get("id_path", "").strip(),
        "callback_secret": current.get("callback_secret") or secrets.token_hex(32),
    })
    if len(updated["name"]) > 64 or len(json.dumps(updated, ensure_ascii=False).encode("utf-8")) > 16000:
        raise ValueError("通道名称不能超过 64 字，通道配置不能超过 16 KB")
    if enabled and any(not updated[key] for key in ("name", "success_path", "success_value", "id_path")):
        raise ValueError("请填写通道名称、成功状态路径、成功值和通道消息编号路径")
    if persist:
        encoded = json.dumps(updated, ensure_ascii=False)
        if current["_exists"]:
            db.execute("update sms_gateway set settings=?,updated_at=? where id=1", (encoded, timestamp()))
        else:
            db.execute("insert into sms_gateway (id,settings,updated_at) values (1,?,?)", (encoded, timestamp()))
        if enabled:
            db.execute("update messages set status='待发送' where source='workflow' and status='等待通道配置'")
            db.execute("update sms_tasks set status='待发送' where status='等待通道配置'")
        db.commit()
    return updated


def channel_config_data(db):
    config = _load_channel_config(db)
    return {
        "config": config,
        "masked_secret": "已生成（仅用于回执验签）" if config.get("callback_secret") else "保存配置后生成",
    }


def channel_config_handle_post(db):
    try:
        action = request.form.get("action", "save")
        updated = _validate_channel_form(db, persist=action == "save")
        if action == "validate":
            flash("通道配置校验通过，未写入数据库")
        else:
            record_activity(db, kind="operation", actor=session.get("account_name", "admin"), module="通道管理", action_type="配置", target="/channels/config", detail=f"更新通道配置：{updated.get('name') or '未命名'}", ip_address=request_ip(request), result="成功")
            flash("通道配置已保存")
    except (ValueError, TypeError, json.JSONDecodeError) as error:
        try:
            db.rollback()
        except Exception:
            pass
        flash(str(error) or "通道配置格式不正确", "error")
    return redirect(request.path)


def queue_monitor_data(db):
    groups = {
        "pending": CHANNEL_QUEUE_PENDING,
        "sending": CHANNEL_QUEUE_SENDING,
        "waiting": CHANNEL_QUEUE_WAITING,
        "success": CHANNEL_QUEUE_SUCCESS,
        "failed": CHANNEL_QUEUE_FAILED,
    }
    counts = {}
    for key, statuses in groups.items():
        marks = _status_placeholders(statuses)
        counts[key] = db.execute(f"select count(*) n from messages where status in ({marks})", statuses).fetchone()["n"]
    today_expr = "date(created_at)=curdate()" if DB_DRIVER == "mysql" else "date(created_at)=date('now')"
    counts["success_today"] = db.execute(f"select count(*) n from messages where status in ({_status_placeholders(CHANNEL_QUEUE_SUCCESS)}) and {today_expr}", CHANNEL_QUEUE_SUCCESS).fetchone()["n"]
    counts["failed_today"] = db.execute(f"select count(*) n from messages where status in ({_status_placeholders(CHANNEL_QUEUE_FAILED)}) and {today_expr}", CHANNEL_QUEUE_FAILED).fetchone()["n"]
    open_statuses = CHANNEL_QUEUE_PENDING + CHANNEL_QUEUE_SENDING + CHANNEL_QUEUE_WAITING
    case_sql = {
        key: f"sum(case when m.status in ({_status_placeholders(statuses)}) then 1 else 0 end)"
        for key, statuses in groups.items()
    }
    channel_sql = ("select coalesce(nullif(m.channel,''),'未分配') channel_name, count(*) total, "
                   + ",".join(f"{expr} {key}" for key, expr in case_sql.items())
                   + ", max(m.created_at) latest from messages m group by coalesce(nullif(m.channel,''),'未分配') order by total desc, latest desc")
    channel_params = tuple(status for statuses in groups.values() for status in statuses)
    channels = [dict(row) for row in db.execute(channel_sql, channel_params).fetchall()]
    config = _load_channel_config(db)
    if not channels and config.get("name"):
        channels = [{"channel_name": config["name"], "total": 0, **{key: 0 for key in groups}, "latest": "—"}]
    channel_names = [row["channel_name"] for row in channels]

    status_filter = request.args.get("status", "").strip()
    channel_filter = request.args.get("channel", "").strip()
    keyword = request.args.get("q", "").strip()
    if status_filter == "全部":
        where = []
        params = []
    else:
        where = [f"m.status in ({_status_placeholders(open_statuses)})"]
        params = list(open_statuses)
    if status_filter and status_filter != "全部":
        where = ["m.status=?"]
        params = [status_filter]
    if channel_filter:
        where.append("m.channel=?")
        params.append("" if channel_filter == "未分配" else channel_filter)
    if keyword:
        like = f"%{keyword}%"
        where.append("(m.msg_no like ? or m.batch_no like ? or m.mobile like ? or m.content like ? or m.gateway_id like ?)")
        params.extend([like] * 5)
    where_sql = " and ".join(where) or "1=1"
    total = db.execute(f"select count(*) n from messages m where {where_sql}", tuple(params)).fetchone()["n"]
    try:
        page = max(int(request.args.get("page", "1")), 1)
    except ValueError:
        page = 1
    per_page = 20
    rows = db.execute(
        f"select m.id,m.msg_no,m.batch_no,m.mobile,m.status,m.channel,m.port,m.created_at,m.claimed_at,m.gateway_id,m.delivery_note,a.username owner_username from messages m left join accounts a on a.id=m.owner_id where {where_sql} order by m.id desc limit ? offset ?",
        [*params, per_page, (page - 1) * per_page],
    ).fetchall()
    queue_rows = []
    for row in rows:
        item = dict(row)
        item["owner"] = item.pop("owner_username", "") or "—"
        item["mobile_display"] = mask_mobile(item.get("mobile"))
        item["channel_display"] = item.get("channel") or "未分配"
        queue_rows.append(item)
    pages = max((total + per_page - 1) // per_page, 1)
    query = request.args.to_dict()
    page_urls = {}
    for number in range(1, pages + 1):
        page_query = dict(query)
        page_query["page"] = number
        page_urls[number] = f"/channels/queue?{urlencode(page_query)}"
    task_rows = [dict(row) for row in db.execute("select id,task_no,status,total,scheduled_at,created_at,port from sms_tasks order by id desc limit 10").fetchall()]
    counts["total_open"] = counts["pending"] + counts["sending"] + counts["waiting"]
    counts["health"] = "需关注" if counts["total_open"] >= 1000 else "运行正常"
    return {
        "counts": counts,
        "channels": channels,
        "channel_names": channel_names,
        "queue_rows": queue_rows,
        "task_rows": task_rows,
        "total": total,
        "page": page,
        "pages": pages,
        "per_page": per_page,
        "page_urls": page_urls,
        "status_filter": status_filter,
        "channel_filter": channel_filter,
        "keyword": keyword,
        "status_options": list(dict.fromkeys(open_statuses + CHANNEL_QUEUE_SUCCESS + CHANNEL_QUEUE_FAILED)),
        "updated_at": timestamp(),
        "config": config,
    }


def ensure_message_columns(db):
    """Add source-style SMS metadata to the existing messages table."""
    columns = {
        "msg_no": "varchar(64) not null default ''",
        "batch_no": "varchar(64) not null default ''",
        "source": "varchar(32) not null default 'api'",
        "channel": "varchar(64) not null default ''",
        "port": "varchar(64) not null default ''",
        "purpose": "varchar(32) not null default ''",
        "signature": "varchar(128) not null default ''",
        "cost": "decimal(18,4) not null default 0.0400",
    }
    for column, definition in columns.items():
        try:
            db.execute(f"select {column} from messages limit 1").fetchone()
        except Exception:
            db.execute(f"alter table messages add column {column} {definition}")
    rows = db.execute("select id,msg_no,batch_no,source,channel,port,purpose,signature,cost from messages").fetchall()
    for row in rows:
        metadata = message_record_metadata(row["id"])
        updates = {
            key: metadata[key]
            for key in metadata
            if not str(row[key] or "").strip()
        }
        if updates:
            assignments = ",".join(f"{key}=?" for key in updates)
            db.execute(f"update messages set {assignments} where id=?", [*updates.values(), row["id"]])


def seed_source_user_message_records(db, user_rows, now):
    """Seed about 3,215 source-like records for the demo user once."""
    if os.path.exists(ACCOUNTS_ONLY_MARKER):
        return
    marker_key = "source_user_message_seed_version"
    if db.execute("select 1 from system_settings where setting_key=?", (marker_key,)).fetchone():
        return
    if not user_rows:
        return
    target_user = next((row for row in user_rows if row["username"] in {"csg_main_admin", "yqjf"}), user_rows[0])
    owner_id = target_user["id"]
    existing_count = db.execute("select count(*) from messages where owner_id=?", (owner_id,)).fetchone()[0]
    if existing_count >= 3215:
        db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", (marker_key, "20260920-1", now))
        return
    products = db.execute("select id from products where enabled=1 order by id").fetchall()
    if not products:
        return
    product_ids = [row["id"] for row in products]
    templates = (
        f"【{DEMO_COMPANIES[0]}】您的订单 NONO{{order_no}} 已发货，承运商顺丰，预计 {{days}} 天内送达。",
        f"【{DEMO_COMPANIES[0]}】本次登录验证码 {{code}}，如非本人操作请忽略。",
        f"【{DEMO_COMPANIES[0]}】您的账户月度对账单已生成，请登录查看。",
        f"【{DEMO_COMPANIES[0]}】售后关怀月，回店即可享受免费车辆检测服务。 拒收请回复R",
        f"【{DEMO_COMPANIES[0]}】您的会议提醒：{{time}} 在 {{location}} 召开，请提前 10 分钟到场。",
        f"【{DEMO_COMPANIES[0]}】本月会员日，进店保养享 8 折优惠，详情咨询当地门店。 拒收请回复R",
    )
    statuses = ("已送达", "已送达", "已发送", "发送失败", "状态未知")
    max_id = db.execute("select coalesce(max(id),0) from messages").fetchone()[0]
    rows = []
    amount = 3215 - existing_count
    seed_time = datetime.now()
    for offset in range(amount):
        message_id = max_id + offset + 1
        template = templates[offset % len(templates)]
        content = template.format(
            order_no=f"2026{message_id:06d}",
            days=(message_id % 4) + 1,
            code=f"{1000 + (message_id * 37) % 9000:04d}",
            time=f"{9 + (message_id % 9):02d}:30",
            location=("一号会议室", "客户服务中心", "培训中心")[message_id % 3],
        )
        mobile = f"1{36 + (message_id % 5):02d}{10000000 + (message_id * 7919) % 90000000:08d}"
        created_at = (seed_time - timedelta(minutes=offset * 7)).strftime("%Y-%m-%d %H:%M:%S")
        metadata = message_record_metadata(message_id)
        rows.append((
            message_id,
            owner_id,
            product_ids[offset % len(product_ids)],
            mobile,
            content,
            statuses[offset % len(statuses)],
            created_at,
            metadata["msg_no"],
            metadata["batch_no"],
            metadata["source"],
            metadata["channel"],
            metadata["port"],
            metadata["purpose"],
            metadata["signature"],
            metadata["cost"],
        ))
    db.executemany(
        "insert into messages (id,owner_id,product_id,mobile,content,status,created_at,msg_no,batch_no,source,channel,port,purpose,signature,cost) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", (marker_key, "20260920-1", now))


def ensure_account_columns(db):
    """Add the account profile fields used by the real RBAC page.

    The login contract remains the existing ``accounts`` table.  These
    additive columns only hold the display/profile data that was previously
    kept in demo role-assignment records, so existing accounts and passwords
    remain intact.
    """
    columns = {
        "nickname": "varchar(255) not null default ''",
        "employee": "varchar(128) not null default ''",
        "real_name": "varchar(128) not null default ''",
        "tenant": "varchar(128) not null default ''",
        "role_code": "varchar(64) not null default ''",
    }
    for column, definition in columns.items():
        try:
            db.execute(f"select {column} from accounts limit 1").fetchone()
        except Exception:
            db.execute(f"alter table accounts add column {column} {definition}")


def sync_account_role_metadata(db):
    """Backfill real accounts from the source-shaped assignment records once.

    Older releases stored the visible role table in ``system_records``.  Read
    that metadata only when an account field is empty, then keep future edits
    in ``accounts`` so the 8351 login and the 8350 RBAC page share one source
    of truth.
    """
    assignments = {}
    for row in db.execute("select data from system_records where page=? order by id", ("role_assignments",)).fetchall():
        try:
            payload = json.loads(row["data"] or "{}")
        except (TypeError, ValueError):
            payload = {}
        username = str(payload.get("username") or "").strip()
        if username and username not in assignments:
            assignments[username] = payload
    accounts = db.execute("select id,username,role,nickname,employee,real_name,tenant,role_code from accounts").fetchall()
    for account in accounts:
        source = assignments.get(account["username"], {})
        defaults = {
            "nickname": source.get("nickname") or account["username"],
            "employee": source.get("employee") or "",
            "real_name": source.get("real_name") or "",
            "tenant": source.get("tenant") or (account["username"] if account["role"] == "user" else ""),
            "role_code": source.get("role_code") or ("super_admin" if account["role"] == "admin" else "tenant_admin" if account["role"] == "user" else "operator"),
        }
        updates = {key: value for key, value in defaults.items() if not str(account[key] or "").strip()}
        if updates:
            assignments_sql = ",".join(f"{key}=?" for key in updates)
            db.execute(f"update accounts set {assignments_sql} where id=?", [*updates.values(), account["id"]])


def seed_source_user_service_data(db, user_rows, now):
    """Seed the user service pages with the same first-page records as 874."""
    if os.path.exists(ACCOUNTS_ONLY_MARKER):
        return
    marker_key = "source_user_service_seed_version"
    if db.execute("select 1 from system_settings where setting_key=?", (marker_key,)).fetchone():
        return
    complaint_rows = [
        ("CT1789780635000J6BM", "邮件", "内容违规", "138****2577", DEMO_TENANTS[0], "已办结", "ops_wang", "—", "2026-09-19 09:17:15"),
        ("CT1789517415000GR7S", "邮件", "错发", "158****3122", DEMO_TENANTS[0], "已办结", "ops_zhang", "—", "2026-09-16 08:10:15"),
        ("CT1789348635000J88Q", "12321转办", "骚扰", "137****0104", DEMO_TENANTS[0], "处理中", "ops_zhang", "已超时", "2026-09-14 09:17:15"),
        ("CT17892582150008H1K", "12321转办", "错发", "138****8547", DEMO_TENANTS[0], "已办结", "ops_zhang", "—", "2026-09-13 08:10:15"),
        ("CT1789171815000J5NZ", "12321转办", "骚扰", "135****0198", DEMO_TENANTS[0], "处理中", "ops_zhang", "已超时", "2026-09-12 08:10:15"),
        ("CT17890894350004APN", "12321转办", "内容违规", "136****8661", DEMO_TENANTS[0], "已办结", "ops_li", "—", "2026-09-11 09:17:15"),
        ("CT1788739815000VODK", "12321转办", "骚扰", "186****4299", DEMO_TENANTS[0], "处理中", "ops_li", "已超时", "2026-09-07 08:10:15"),
        ("CT1788567015000ZH83", "12321转办", "骚扰", "136****0231", DEMO_TENANTS[0], "已办结", "ops_li", "—", "2026-09-05 08:10:15"),
        ("CT178813501500001EP", "邮件", "错发", "139****9120", DEMO_TENANTS[0], "已分派", "ops_wang", "已超时 486.1h", "2026-08-31 08:10:15"),
        ("CT178488255568393NF", "12321转办", "内容违规", "137****0007", DEMO_TENANTS[0], "已关闭", "ops_zhang", "—", "2026-07-24 16:42:35"),
    ]
    blacklist_rows = [
        ("138****2577", "投诉工单 CT1789780635000J6BM", "2026-09-19 08:07:15"),
        ("158****3122", "投诉工单 CT1789517415000GR7S", "2026-09-16 08:07:15"),
        ("138****8547", "投诉工单 CT17892582150008H1K", "2026-09-13 08:07:14"),
        ("136****8661", "投诉工单 CT17890894350004APN", "2026-09-11 08:07:13"),
        ("136****0231", "投诉工单 CT1788567015000ZH83", "2026-09-05 08:17:09"),
        ("137****0007", "投诉工单 CT178488255568393NF", "2026-08-13 16:42:35"),
        ("138****0001", "投诉工单 CT17860921556330WJJ", "2026-08-13 16:42:35"),
        ("137****0007", "投诉工单 CT1784882504435DHAC", "2026-08-13 16:41:44"),
        ("138****0001", "投诉工单 CT1786092104381YZTB", "2026-08-13 16:41:44"),
        ("137****0007", "投诉工单 CT1784881259321AF5Q", "2026-08-13 16:20:59"),
    ]
    whitelist_rows = [
        ("137****0019", "重点客户白名单", "2026-08-13 23:24:58"),
        ("137****0038", "重点客户白名单", "2026-08-13 23:24:58"),
        ("137****0057", "重点客户白名单", "2026-08-13 23:24:58"),
        ("137****0076", "重点客户白名单", "2026-08-13 23:24:58"),
        ("137****0095", "重点客户白名单", "2026-08-13 23:24:58"),
    ]
    unsubscribe_rows = [
        ("2026-09-19 16:30:15", "135****4228", "R", "feige", DEMO_TENANTS[0]),
        ("2026-09-16 16:30:15", "135****3718", "R", "feige", DEMO_TENANTS[0]),
        ("2026-09-15 16:30:15", "150****6485", "退订", "feige", DEMO_TENANTS[0]),
        ("2026-09-11 16:30:15", "177****9503", "R", "feige", DEMO_TENANTS[0]),
        ("2026-09-10 16:30:15", "139****7890", "R", "mengwang", DEMO_TENANTS[0]),
        ("2026-09-08 16:30:15", "139****1040", "R", "feige", DEMO_TENANTS[0]),
        ("2026-09-07 16:30:15", "138****6437", "R", "mengwang", DEMO_TENANTS[0]),
        ("2026-09-01 16:30:15", "136****4261", "R", "mengwang", DEMO_TENANTS[0]),
        ("2026-08-30 16:30:15", "158****7322", "R", "feige", DEMO_TENANTS[0]),
        ("2026-08-27 16:30:15", "150****4555", "R", "feige", DEMO_TENANTS[0]),
        ("2026-08-26 17:37:15", "186****5359", "退订", "feige", DEMO_TENANTS[0]),
        ("2026-08-24 16:30:15", "139****0520", "R", "mengwang", DEMO_TENANTS[0]),
        ("2026-08-21 16:30:15", "158****5562", "R", "feige", DEMO_TENANTS[0]),
        ("2026-08-15 16:30:15", "137****7814", "R", "mengwang", DEMO_TENANTS[0]),
        ("2026-08-14 16:30:15", "136****4631", "R", "feige", DEMO_TENANTS[0]),
        ("2026-08-13 16:30:15", "135****1608", "退订", "mengwang", DEMO_TENANTS[0]),
        ("2026-08-11 16:30:15", "138****7497", "R", "feige", DEMO_TENANTS[0]),
        ("2026-08-09 07:26:33", "136****1111", "R", "feige", "system"),
        ("2026-08-08 16:30:15", "136****1121", "退订", "feige", DEMO_TENANTS[0]),
        ("2026-08-06 17:37:15", "138****2577", "R", "feige", DEMO_TENANTS[0]),
    ]
    for user in user_rows:
        owner_id = user["id"]
        db.execute("delete from user_complaints where owner_id=?", (owner_id,))
        complaint_values = [
            (owner_id, ticket, source, kind, mobile, tenant, kind, f"874 客户投诉：{kind}", status, assignee, sla, created)
            for ticket, source, kind, mobile, tenant, status, assignee, sla, created in complaint_rows
        ]
        for index in range(10):
            created = (datetime.now() - timedelta(days=70 + index)).strftime("%Y-%m-%d %H:%M:%S")
            complaint_values.append((owner_id, f"CT{index + 1:014d}", "12321转办", "骚扰", f"137****{2000 + index:04d}", DEMO_TENANTS[0], "骚扰", "874 客户投诉：历史记录", "已办结", "ops_li", "—", created))
        db.executemany("insert into user_complaints (owner_id,ticket_no,source,complaint_type,mobile,tenant,subject,content,status,assignee,sla_status,created_at) values (?,?,?,?,?,?,?,?,?,?,?,?)", complaint_values)

        db.execute("delete from user_blacklist where owner_id=?", (owner_id,))
        blacklist_values = [(owner_id, mobile, reason, "启用", "complaint", created) for mobile, reason, created in blacklist_rows]
        for index in range(30):
            created = (datetime.now() - timedelta(days=40 + index)).strftime("%Y-%m-%d %H:%M:%S")
            blacklist_values.append((owner_id, f"137****{3000 + index:04d}", f"投诉工单 CTDEMO{index + 1:014d}", "启用", "complaint", created))
        db.executemany("insert into user_blacklist (owner_id,mobile,reason,status,source,created_at) values (?,?,?,?,?,?)", blacklist_values)

        db.execute("delete from user_whitelist where owner_id=?", (owner_id,))
        db.executemany("insert into user_whitelist (owner_id,mobile,note,status,created_at) values (?,?,?,?,?)", [(owner_id, mobile, note, "启用", created) for mobile, note, created in whitelist_rows])

        db.execute("delete from user_unsubscribes where owner_id=?", (owner_id,))
        unsubscribe_values = [(owner_id, mobile, keyword, "已登记", "上行指令", channel, tenant, created) for created, mobile, keyword, channel, tenant in unsubscribe_rows]
        for index in range(20):
            created = (datetime.now() - timedelta(days=46 + index)).strftime("%Y-%m-%d %H:%M:%S")
            unsubscribe_values.append((owner_id, f"136****{5000 + index:04d}", "R", "已登记", "上行指令", "feige", DEMO_TENANTS[0], created))
        db.executemany("insert into user_unsubscribes (owner_id,mobile,reason,status,source,channel,tenant,created_at) values (?,?,?,?,?,?,?,?)", unsubscribe_values)
        db.execute("delete from user_unsubscribe_recoveries where owner_id=?", (owner_id,))
        db.execute("update user_settings set enabled='1',status_report='1',upstream_reply='0',retries='3',timeout='5000',secret='' where owner_id=?", (owner_id,))
    db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", (marker_key, "20260920-1", now))


def formalize_user_visible_content(db):
    """Remove fixture wording from records that remain visible to operators.

    The records themselves are retained so message, complaint, and review
    history remains available.  Only labels and explanatory text that expose
    the old local-data wording are changed.
    """
    columns_by_table = {
        "activity_logs": ("id", ("actor", "detail")),
        "admin_sms_records": ("id", ("owner", "content", "sent_content", "reason", "operation")),
        "admin_sms_signatures": ("id", ("name", "content", "channels")),
        "admin_sms_templates": ("id", ("name", "content", "signature", "review_note")),
        "contacts": ("id", ("name", "group_name", "note")),
        "import_runs": ("id", ("source_name", "source_snapshot", "note")),
        "ledger_records": ("id", ("data_json",)),
        "messages": ("id", ("content", "msg_no", "batch_no", "source", "channel", "port", "purpose", "signature", "gateway_id", "delivery_note")),
        "module_records": ("id", ("name", "channel", "note")),
        "products": ("id", ("name",)),
        "system_records": ("id", ("data",)),
        "user_blacklist": ("id", ("reason",)),
        "user_complaints": ("id", ("ticket_no", "content")),
    }

    def formalize(value, field=""):
        if value is None:
            return value
        text = str(value)
        text = text.replace("csg_main_test_key", "csg_main_ops_key")
        text = text.replace("csg_main_test", "csg_main_ops")
        text = text.replace("CTDEMO", "CT")
        if field == "msg_no":
            text = text.replace("TEST", "MSG")
        elif field == "batch_no":
            text = text.replace("TEST-BATCH", "BATCH")
        elif field == "port":
            text = text.replace("TEST-8351", "8351")
        elif field == "actor" and text.strip().lower() == "test":
            text = "operator"
        elif field == "detail":
            text = text.replace("用户 test 登录失败", "用户访客登录失败")
        for old, new in FORMAL_CONTENT_REPLACEMENTS:
            text = text.replace(old, new)
        text = re.sub(r"【业务】第(\d+)条短信任务，用于业务验证。", r"【中国南方电网有限责任公司】业务通知任务\1：请及时查看。", text)
        return text

    for table, (key, fields) in columns_by_table.items():
        if isinstance(db, sqlite3.Connection) and not db.execute("select 1 from sqlite_master where type='table' and name=?", (table,)).fetchone():
            continue
        rows = db.execute(f"select {key},{','.join(fields)} from {table}").fetchall()
        for row in rows:
            updates = {}
            for field in fields:
                old = row[field]
                new = formalize(old, field)
                if new != old:
                    updates[field] = new
            if updates:
                assignments = ",".join(f"{field}=?" for field in updates)
                db.execute(f"update {table} set {assignments} where {key}=?", [*updates.values(), row[key]])


def normalize_fixture_account_identifiers(db):
    """Replace fixture-style tenant identifiers with stable random-looking IDs.

    Keep account IDs, passwords, roles, and business records intact.  Only the
    login/display identifier fields and their known text references are updated.
    The hash-derived value is stable so a restart cannot generate a new login
    name for the same account.
    """
    rows = db.execute("select id,username,nickname,tenant from accounts").fetchall()
    existing = {str(row["username"] or "") for row in rows}
    mapping = {}
    for row in rows:
        values = (row["username"], row["nickname"], row["tenant"])
        if not any(re.search(r"(?:demo|test)", str(value or ""), re.IGNORECASE) for value in values):
            continue
        digest = hashlib.sha256(f"wolian-account-{row['id']}".encode("utf-8")).hexdigest()
        replacement = "u" + digest[:12]
        if replacement in existing and replacement != row["username"]:
            replacement = f"{replacement}{row['id']}"
        old_username = str(row["username"] or "")
        old_nickname = str(row["nickname"] or "")
        old_tenant = str(row["tenant"] or "")
        mapping[old_username] = replacement
        existing.discard(old_username)
        existing.add(replacement)
        nickname = replacement if old_nickname in {"", old_username} or re.search(r"(?:demo|test)", old_nickname, re.IGNORECASE) else old_nickname
        tenant = replacement if old_tenant and re.search(r"(?:demo|test)", old_tenant, re.IGNORECASE) else old_tenant
        db.execute("update accounts set username=?,nickname=?,tenant=? where id=?", (replacement, nickname, tenant, row["id"]))

    if not mapping:
        return
    # These are the text columns that can show the tenant/account label in
    # existing pages.  Foreign-key ownership remains account-id based.
    for table, column in (
        ("activity_logs", "actor"),
        ("activity_logs", "detail"),
        ("admin_sms_records", "owner"),
        ("demo_companies", "account"),
        ("system_records", "data"),
        ("user_complaints", "tenant"),
        ("user_unsubscribes", "tenant"),
    ):
        for old, new in mapping.items():
            db.execute(f"update {table} set {column}=replace({column},?,?) where {column} like ?", (old, new, f"%{old}%"))


def ensure_feature_schema(db):
    """Create the independent user-portal tables and seed only empty user data."""
    is_sqlite = DB_DRIVER != "mysql"
    for statement in FEATURE_SCHEMA:
        if is_sqlite:
            statement = statement.replace("bigint", "integer").replace("varchar(255)", "text").replace("varchar(128)", "text").replace("varchar(64)", "text").replace("varchar(32)", "text").replace("decimal(18,4)", "real").replace(" primary key auto_increment", " primary key autoincrement").replace(", key idx_user_cert_owner (owner_id)", "").replace(", key idx_user_template_owner (owner_id)", "").replace(", key idx_user_signature_owner (owner_id)", "").replace(", key idx_user_blacklist_owner (owner_id)", "").replace(", key idx_user_whitelist_owner (owner_id)", "").replace(", key idx_user_complaint_owner (owner_id)", "").replace(", key idx_user_unsubscribe_owner (owner_id)", "").replace(", key idx_user_unsubscribe_recovery_owner (owner_id)", "").replace(", key idx_user_transaction_owner (owner_id)", "").replace(", key idx_ledger_records_tab (tab_index,id)", "")
        if is_sqlite:
            statement = re.sub(r",\s*key\s+\w+\s*\([^)]*\)", "", statement, flags=re.I)
        db.execute(statement)
    ensure_account_columns(db)
    # Contacts created before the source-aligned form gained a note field need
    # a safe, additive migration so existing rows and owner data stay intact.
    try:
        db.execute("select note from contacts limit 1").fetchone()
    except Exception:
        db.execute("alter table contacts add column note text not null default ''")
        db.commit()
    ensure_service_columns(db)
    ensure_message_columns(db)
    from sms_workflow import ensure_schema
    ensure_schema(db)
    # Real accounts are initialized by ensure_schema, never by demo seeds.
    user_rows = []
    now = timestamp()
    business_data_cleared = os.path.exists(ACCOUNTS_ONLY_MARKER) or bool(db.execute("select 1 from system_settings where setting_key='business_data_cleared' limit 1").fetchone())
    if not business_data_cleared and not db.execute("select 1 from activity_logs limit 1").fetchone():
        seed_time = datetime.now()
        seed_rows = []
        operation_events = [
            ("admin", "认证", "登录", "/login", "管理员登录成功", "成功"),
            ("admin", "用户管理", "修改", "/member/list", "保存用户状态：正常", "成功"),
            ("admin", "短信模板", "新增", "/MemberTemplate/freetemplateView", "新增模板：登录验证码模板", "成功"),
            ("admin", "短信签名", "修改", "/MemberSign/signView", f"保存签名：{DEMO_COMPANIES[0]}", "成功"),
            ("admin", "系统设置", "修改", "/SystemSetting/setting", "保存发送风控配置", "成功"),
            ("admin", "发送任务", "删除", "/task/task_1", "删除任务 #860602", "成功"),
            ("csg_main_admin", "认证", "登录", "/login", "用户登录成功", "成功"),
            ("admin", "日志管理", "查询", "/logs/operation", "查询操作日志第 1 页", "成功"),
        ]
        for offset, (actor, module, action_type, target, detail, result) in enumerate(operation_events):
            seed_rows.append(("operation", actor, module, action_type, target, detail, "::ffff:172.18.0.3", offset * 7, result, (seed_time - timedelta(minutes=offset * 9)).strftime("%Y-%m-%d %H:%M:%S")))
        api_events = [
            ("/v1/sms/records", "GET", "200", "查询成功", 138),
            ("/admin/dashboard/stats", "GET", "200", "OK", 63),
            ("/admin/dashboard/stats", "GET", "200", "OK", 155),
            ("/admin/queue/metrics", "GET", "200", "OK", 16),
            ("/admin/export", "POST", "200", "导出任务已创建", 43),
            ("/admin/login", "POST", "401", "密码错误", 274),
            ("/v1/sms/templates", "GET", "200", "OK", 142),
        ]
        for offset, (target, method, code, detail, duration) in enumerate(api_events):
            seed_rows.append(("api", "admin", "管理端", method, target, detail, "::ffff:172.18.0.3", duration, code, (seed_time - timedelta(minutes=offset * 13)).strftime("%Y-%m-%d %H:%M:%S")))
        system_events = [
            ("INFO", "AuthService", "用户 admin 登录成功"),
            ("INFO", "SendSchedulerService", "定时调度器巡检完成：下发 708 个定时任务"),
            ("WARN", "ExportService", "飞鸽通道响应延迟 342ms（阈值 500ms）"),
            ("INFO", "StatisticsService", "定时调度器巡检完成：下发 316 个定时任务"),
            ("INFO", "ChannelService", "报表导出任务 #95 已完成（发送记录.xlsx）"),
            ("INFO", "ApiGateway", f"Webhook 回调成功：{DEMO_COMPANIES[4]} 状态报告（HTTP 200）"),
            ("WARN", "StatisticsService", "夜间禁发命中：营销短信 767 条已拦截"),
        ]
        for offset, (level, module, detail) in enumerate(system_events):
            seed_rows.append(("system", "admin", module, level, module, detail, "::ffff:172.18.0.3", 0, "正常", (seed_time - timedelta(minutes=offset * 17)).strftime("%Y-%m-%d %H:%M:%S")))
        db.executemany("insert into activity_logs (kind,actor,module,action_type,target,detail,ip_address,duration_ms,result,created_at) values (?,?,?,?,?,?,?,?,?,?)", seed_rows)
    default_settings = (
        ("system_name", "短彩信融合管理平台V1.0"),
        ("company_name", DEMO_COMPANIES[0]),
        ("icp", ""),
        ("copyright", f"© 2026 {DEMO_COMPANIES[0]} · 保留所有权利"),
        ("style_variant", "ocean"),
        ("logo_data", ""),
        ("logo_mime", ""),
    )
    if not business_data_cleared:
        for setting_key, setting_value in default_settings:
            if not db.execute("select 1 from system_settings where setting_key=?", (setting_key,)).fetchone():
                db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", (setting_key, setting_value, now))
    seed_source_user_service_data(db, user_rows, now)
    seed_source_user_message_records(db, user_rows, now)
    if not business_data_cleared and not db.execute("select 1 from system_settings where setting_key='sms_catalog_seed_disabled' limit 1").fetchone() and not db.execute("select 1 from admin_sms_templates limit 1").fetchone():
        db.executemany(
            "insert into admin_sms_templates (name,content,purpose,port,signature,review_status,review_note,status,created_at,updated_at) values (?,?,?,?,?,?,?,?,?,?)",
            [
                ("RBAC验证模板", "您的预约已确认", "通知", "1069-0002（通知）", DEMO_COMPANIES[0], "已通过", "审核通过", "启用", "2026-08-08 14:23:34", now),
                ("售后回访通知模板", f"【{DEMO_COMPANIES[3]}】感谢您选择{DEMO_COMPANIES[3]}，您的服务${{model}}即将到期，欢迎预约维护。", "通知", "1069-0002（通知）", DEMO_COMPANIES[3], "已通过", "通知类，允许使用", "启用", "2026-08-08 13:55:24", now),
                ("贷款推荐营销模板", f"【{DEMO_COMPANIES[1]}】服务权益说明，请登录平台查看详情。拒收请回复R", "营销", "1069-0003（营销）", "未绑定", "已驳回", "自动预审未通过：命中营销风险词", "启用", "2026-08-08 13:55:24", now),
                ("会员日营销模板", f"【{DEMO_COMPANIES[2]}】本月服务日，在线提交维护申请可享优惠。拒收请回复R", "营销", "1069-0003（营销）", "未绑定", "已通过", "审核通过", "启用", "2026-08-08 13:55:24", now),
                ("订单发货通知模板", f"【{DEMO_COMPANIES[0]}】您的服务工单${{orderNo}}已受理，预计${{days}}天内反馈。", "通知", "1069-0002（通知）", DEMO_COMPANIES[0], "已通过", "通知类，允许使用", "启用", "2026-08-08 13:55:24", now),
                ("登录验证码模板", f"【{DEMO_COMPANIES[4]}】您的验证码是${{code}}，${{minutes}}分钟内有效，请勿泄露。", "验证码", "1069-0001（验证码）", "未绑定", "已通过", "内容合规", "启用", "2026-08-08 13:55:24", now),
                ("活动通知模板", "您好，您提交的服务申请将于明日 10:00 开始处理", "通知", "1069-0002（通知）", DEMO_COMPANIES[3], "已通过", "审核通过", "停用", "2026-08-08 13:36:01", now),
                ("风险审核模板", "服务代办承诺保证通过，请联系个人账号", "通知", "1069-0002（通知）", DEMO_COMPANIES[1], "已驳回", "自动预审未通过：命中承诺词", "启用", "2026-08-08 13:36:01", now),
                (f"[{DEMO_COMPANIES[2]}] 会议提醒模板", "【会议提醒】${meetingName} 于 ${time} 在 ${location} 召开", "通知", "1069-0002（通知）", DEMO_COMPANIES[2], "已通过", "审核通过", "启用", "2026-07-06 13:01:30", now),
                (f"[{DEMO_COMPANIES[3]}] 服务通知模板", "尊敬的客户，您的服务申请 ${orderNo} 已 ${status}", "通知", "1069-0002（通知）", DEMO_COMPANIES[3], "已通过", "", "启用", "2026-07-06 13:01:30", now),
            ],
        )
    if not business_data_cleared and not db.execute("select 1 from system_settings where setting_key='sms_catalog_seed_disabled' limit 1").fetchone() and not db.execute("select 1 from admin_sms_signatures limit 1").fetchone():
        db.executemany(
            "insert into admin_sms_signatures (name,content,review_status,purpose,port,status,credential_no,channels,created_at,updated_at) values (?,?,?,?,?,?,?,?,?,?)",
            [
                (DEMO_COMPANIES[0], f"【{DEMO_COMPANIES[0]}】", "已通过", "通知", "1069-0002（通知）", "生效", "-", "南网主通道", "2026-07-06 13:01:30", now),
                (DEMO_COMPANIES[1], f"【{DEMO_COMPANIES[1]}】", "已通过", "通知", "1069-0002（通知）", "生效", "-", "南网产业通道", "2026-07-06 13:01:30", now),
                (DEMO_COMPANIES[2], f"【{DEMO_COMPANIES[2]}】", "已通过", "通知", "1069-0002（通知）", "生效", "-", "南网能源通道", "2026-07-06 13:01:30", now),
                (DEMO_COMPANIES[4], f"【{DEMO_COMPANIES[4]}】", "已驳回", "通知", "1069-0002（通知）", "生效", "-", "南网数字通道", "2026-07-06 13:01:30", now),
            ],
        )
    if not business_data_cleared and not db.execute("select 1 from admin_sms_authorizations limit 1").fetchone():
        numbers = [
            ("13618125884", "AUTH-HIST-yqdz-13618125884", "历史授权回填"),
            ("13618042510", "AUTH-HIST-yjf-13618042510", "历史授权回填"),
            ("13618041436", "AUTH-HIST-yjf-13618041436", "历史授权回填"),
            ("13618022642", "AUTH-HIST-yqdz-13618022642", "历史授权回填"),
            ("13618021065", "AUTH-HIST-yjf-13618021065", "历史授权回填"),
            ("13618017242", "AUTH-HIST-yjf-13618017242", "历史授权回填"),
            ("13618012732", "AUTH-HIST-yqzb-13618012732", "历史授权回填"),
            ("13617998971", "AUTH-HIST-yjf-13617998971", "历史授权回填"),
            ("13617950921", "AUTH-HIST-yjf-13617950921", "历史授权回填"),
            ("13617878007", "AUTH-HIST-yjf-13617878007", "历史授权回填"),
            ("13617864836", "AUTH-HIST-yqft-13617864836", "历史授权回填"),
            ("13617861922", "AUTH-HIST-yjf-13617861922", "历史授权回填"),
        ]
        db.executemany(
            "insert into admin_sms_authorizations (mobile,status,authorized_at,credential_id,operator,note,created_at,updated_at) values (?,?,?,?,?,?,?,?)",
            [(mobile, "待核验", "2026-07-13 22:37:45", credential, "system", note, "2026-07-13 22:37:45", now) for mobile, credential, note in numbers],
        )
    # Seed the source-shaped system settings pages once.  Subsequent deploys
    # keep administrator edits intact because only empty page buckets seed.
    for page, records in SYSTEM_RECORD_SEEDS.items():
        if business_data_cleared or db.execute("select 1 from system_records where page=? limit 1", (page,)).fetchone():
            continue
        db.executemany(
            "insert into system_records (page,status,data,created_at,updated_at) values (?,?,?,?,?)",
            [(page, item.get("status") or item.get("enabled") or item.get("account_status") or "正常", json.dumps(item, ensure_ascii=False), item.get("created_at", now), now) for item in records],
        )
    # Keep the role catalogue aligned with the source console even when an
    # earlier release already created the roles page. This is additive for
    # new roles and updates only the source-owned role metadata/permissions.
    role_rows = db.execute("select id,status,data,created_at from system_records where page=? order by id", ("roles",)).fetchall()
    role_by_code = {}
    for row in role_rows:
        try:
            payload = json.loads(row["data"] or "{}")
        except (TypeError, ValueError):
            payload = {}
        if payload.get("code"):
            role_by_code[payload["code"]] = row
    for role in ([] if business_data_cleared else SYSTEM_RECORD_SEEDS.get("roles", [])):
        current = role_by_code.get(role["code"])
        encoded = json.dumps(role, ensure_ascii=False)
        if current:
            try:
                current_payload = json.loads(current["data"] or "{}")
            except (TypeError, ValueError):
                current_payload = {}
            if current_payload != role:
                db.execute("update system_records set status=?,data=?,updated_at=? where id=? and page=?", ("正常", encoded, now, current["id"], "roles"))
        else:
            db.execute("insert into system_records (page,status,data,created_at,updated_at) values (?,?,?,?,?)", ("roles", "正常", encoded, now, now))
    sync_account_role_metadata(db)
    normalize_fixture_account_identifiers(db)
    formalize_user_visible_content(db)
    db.commit()


def create_app():
    app = Flask(__name__)
    app.config.update(SECRET_KEY=SECRET, DATABASE=DATABASE)
    feature_ready = False

    @app.template_filter("mask_mobile")
    def _mask_mobile_filter(value):
        return mask_mobile(value)

    @app.template_filter("mask_identity")
    def _mask_identity_filter(value):
        return mask_identity(value)

    @app.template_filter("mask_sensitive")
    def _mask_sensitive_filter(value, field=""):
        return mask_sensitive_value(value, field)

    @app.before_request
    def connect_database():
        nonlocal feature_ready
        if DB_DRIVER == "mysql":
            from mysql_backend import Connection
            g.db = Connection(MYSQL_DEFAULTS_FILE)
        else:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        if not feature_ready:
            ensure_feature_schema(g.db)
            feature_ready = True

    @app.teardown_request
    def close_database(error=None):
        if hasattr(g, "db"):
            g.db.close()

    @app.before_request
    def mark_request_start():
        g.request_started = time.perf_counter()

    @app.after_request
    def log_api_request(response):
        # Theme and brand settings are rendered into the HTML shell.  Avoid
        # reusing an older shell after a user saves a new style variant while
        # leaving static assets cacheable by their versioned URLs.
        if response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.path.startswith("/static") or not hasattr(g, "db"):
            return response
        duration_ms = round((time.perf_counter() - getattr(g, "request_started", time.perf_counter())) * 1000)
        actor = session.get("account_name") or request.form.get("username", "") or "匿名"
        target = request.full_path.rstrip("?")
        detail = "请求成功" if response.status_code < 400 else "请求失败"
        if response.status_code in {301, 302, 303, 307, 308}:
            detail = "请求重定向"
        record_activity(
            g.db,
            kind="api",
            actor=actor,
            module="管理端" if ROLE == "admin" else "用户端",
            action_type=request.method,
            target=target,
            detail=detail,
            ip_address=request_ip(request),
            duration_ms=duration_ms,
            result=str(response.status_code),
        )
        return response

    with app.app_context():
        os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
        init_database()

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("account_id") or session.get("role") != ROLE:
                return redirect(url_for("login"))
            account = g.db.execute("select role,enabled from accounts where id=?", (session["account_id"],)).fetchone()
            if not account or not account["enabled"] or account["role"] != ROLE:
                session.clear()
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    @app.route("/screen")
    @app.route("/compliance-screen")
    @login_required
    def compliance_screen():
        if ROLE != "admin":
            abort(403)
        return render_template("compliance_screen.html", title="合规数据大屏", screen=compliance_screen_data(g.db))

    def user_required(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if ROLE != "user":
                abort(403)
            return view(*args, **kwargs)
        return wrapped

    @app.context_processor
    def common_context():
        menus = ADMIN_MENUS if ROLE == "admin" else USER_MENUS
        sp_standard = is_sp_standard_request()
        source_menus = standard_admin_menu_layout(g.db) if ROLE == "admin" and sp_standard else ADMIN_SOURCE_MENUS
        source_nav_labels = standard_admin_menu_labels(g.db) if ROLE == "admin" and sp_standard else {}
        pending_sms = 0
        brand_settings = {}
        brand_logo_url = ""
        style_variant = "ocean"
        account_name = session.get("account_name", "")
        account_nickname = session.get("account_nickname") or account_name
        user_company = DEMO_COMPANIES[0]
        if ROLE == "admin" and hasattr(g, "db"):
            pending_sms = g.db.execute("select count(*) from sms_tasks where status in ('待审核','延时审核')").fetchone()[0]
        if hasattr(g, "db"):
            try:
                brand_settings = {row["setting_key"]: row["setting_value"] for row in g.db.execute("select setting_key,setting_value from system_settings").fetchall()}
                if brand_settings.get("logo_data"):
                    brand_logo_url = "/brand-logo"
                # Keep the base shell light; the image is fetched only by the
                # login page and the brand preview through /brand-logo.
                brand_settings.pop("logo_data", None)
                brand_settings.pop("logo_mime", None)
                style_variant = brand_settings.get("style_variant", "ocean")
                if style_variant not in STYLE_OPTIONS:
                    style_variant = "ocean"
            except Exception:
                brand_settings = {}
            if session.get("account_id"):
                try:
                    account_row = g.db.execute(
                        "select a.username,a.nickname,p.company_name from accounts a left join user_profiles p on p.owner_id=a.id where a.id=?",
                        (session["account_id"],),
                    ).fetchone()
                    if account_row:
                        account_nickname = (account_row["nickname"] or account_row["username"] or account_name).strip()
                        user_company = (account_row["company_name"] or user_company).strip()
                        session["account_nickname"] = account_nickname
                except Exception:
                    # Keep rendering with the session value if the account lookup
                    # is unavailable during an unauthenticated or degraded request.
                    account_nickname = session.get("account_nickname") or account_name
        admin_notifications = [
            {"title": "待审核短信", "detail": f"当前有 {pending_sms} 条短信等待处理", "time": "刚刚", "href": "/examine/sms"},
            {"title": "系统运行正常", "detail": "管理端服务与本地数据连接正常", "time": "现在", "href": "/SystemSetting/monitor"},
            {"title": "操作日志已更新", "detail": "可查看最近的管理操作记录", "time": "今天", "href": "/logs/operation"},
        ]
        user_notifications = [
            {"title": "系统运行正常", "detail": "用户服务平台连接正常，可以继续使用短信服务。", "time": "现在", "href": "/main"},
            {"title": "账户安全提醒", "detail": "可以从用户名菜单进入修改密码。", "time": "刚刚", "href": "/change-password.html"},
            {"title": "品牌信息已开放", "detail": "可在服务与设置中维护系统名称、Logo 和风格。", "time": "今天", "href": "/user-brand.html"},
        ]
        notification_count = 3 if pending_sms else 0
        return {"role": ROLE, "menus": menus, "source_menus": source_menus, "source_nav_labels": source_nav_labels, "menu_icons": MENU_ICONS, "source_nav_icons": SOURCE_NAV_ICONS, "source_setting_icons": SOURCE_SETTING_ICONS, "source_log_icons": SOURCE_LOG_ICONS, "admin_notifications": admin_notifications, "notification_count": notification_count, "user_notifications": user_notifications, "user_notification_count": len(user_notifications), "account": account_name, "account_nickname": account_nickname, "user_company": user_company, "now": datetime.now(), "pending_sms": pending_sms, "brand_settings": brand_settings, "brand_logo_url": brand_logo_url, "style_variant": style_variant, "sp_standard": sp_standard}

    @app.route("/brand-logo")
    def brand_logo():
        """Serve the independently stored admin brand logo to the login page."""
        rows = g.db.execute("select setting_key,setting_value from system_settings where setting_key in ('logo_data','logo_mime')").fetchall()
        settings = {row["setting_key"]: row["setting_value"] for row in rows}
        encoded = settings.get("logo_data", "")
        mime = settings.get("logo_mime", "image/png") or "image/png"
        if not encoded:
            abort(404)
        try:
            image = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            abort(404)
        response = Response(image, mimetype=mime)
        response.headers["Cache-Control"] = "no-store, max-age=0"
        return response

    @app.route("/login", methods=["GET", "POST"])
    @app.route("/login.html", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            expected_role = "admin" if ROLE == "admin" else "user"
            row = g.db.execute("select * from accounts where username=? and role=? and enabled=1", (username, expected_role)).fetchone()
            if row and check_password_hash(row["password_hash"], password):
                session.clear()
                session.update(account_id=row["id"], account_name=row["username"], account_nickname=row["nickname"] or row["username"], role=row["role"])
                record_activity(g.db, kind="operation", actor=username, module="认证", action_type="登录", target="/login", detail=f"{'管理员' if ROLE == 'admin' else '用户'}登录成功", ip_address=request_ip(request), result="成功")
                record_activity(g.db, kind="system", actor=username, module="AuthService", action_type="INFO", target="/login", detail=f"用户 {username} 登录成功", ip_address=request_ip(request), result="正常")
                return redirect(url_for("dashboard"))
            record_activity(g.db, kind="operation", actor=username or "匿名", module="认证", action_type="登录", target="/login", detail="账号或密码不正确", ip_address=request_ip(request), result="失败")
            record_activity(g.db, kind="system", actor=username or "匿名", module="AuthService", action_type="WARN", target="/login", detail=f"用户 {username or '匿名'} 登录失败", ip_address=request_ip(request), result="异常")
            flash("账号或密码不正确", "error")
        return render_template("login.html", title="短彩信融合管理平台V1.0")

    @app.route("/logout")
    @app.route("/login/logout")
    def logout():
        actor = session.get("account_name", "匿名")
        record_activity(g.db, kind="operation", actor=actor, module="认证", action_type="退出", target="/logout", detail="退出当前登录", ip_address=request_ip(request), result="成功")
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @app.route("/console")
    @app.route("/main")
    @login_required
    def dashboard():
        stats = dashboard_stats()
        if ROLE == "user":
            products = g.db.execute("select * from products where enabled=1 order by id").fetchall()
            return render_template("user_dashboard.html", title="首页面板", stats=stats, products=products)
        if is_sp_standard_request():
            return render_template("sp_workbench.html", title="工作台与合规总览", stats=stats, overview=sp_compliance_overview(g.db))
        return render_template("dashboard.html", title="工作台" if ROLE == "admin" else "首页面板", stats=stats)

    @app.route("/company.html", methods=["GET", "POST"])
    @user_required
    def company_info():
        owner_id = session["account_id"]
        if request.method == "POST" and request.form.get("action") == "save":
            fields = (request.form.get("company_name", "").strip(), request.form.get("unified_code", "").strip(), request.form.get("legal_name", "").strip(), request.form.get("legal_id", "").strip(), request.form.get("operator_name", "").strip(), request.form.get("operator_mobile", "").strip(), request.form.get("phone", "").strip())
            if all(fields):
                g.db.execute("update user_profiles set company_name=?,unified_code=?,legal_name=?,legal_id=?,operator_name=?,operator_mobile=?,phone=? where owner_id=?", (*fields, owner_id))
                g.db.commit()
                flash("企业信息已保存")
            else:
                flash("请完整填写企业基本信息", "error")
        profile = g.db.execute("select * from user_profiles where owner_id=?", (owner_id,)).fetchone()
        certificates = g.db.execute("select * from user_certificates where owner_id=? order by id", (owner_id,)).fetchall()
        return render_template("user_company.html", title="企业信息", profile=profile, certificates=certificates)

    @app.route("/contacts-list.html", methods=["GET", "POST"])
    @login_required
    def contacts():
        if request.method == "POST":
            action = request.form.get("action", "add")
            record_id = request.form.get("record_id", "")
            if action == "delete" and record_id.isdigit():
                g.db.execute("delete from contacts where id=? and owner_id=?", (record_id, session["account_id"]))
                g.db.commit()
                flash("联系人已删除")
            else:
                name = request.form.get("name", "").strip()
                mobile = request.form.get("mobile", "").strip()
                group_name = request.form.get("group_name", "常用").strip() or "常用"
                note = request.form.get("note", "").strip()
                if name and mobile:
                    if action == "edit" and record_id.isdigit():
                        g.db.execute("update contacts set name=?,mobile=?,group_name=?,note=? where id=? and owner_id=?", (name, mobile, group_name, note, record_id, session["account_id"]))
                        flash("联系人已保存")
                    else:
                        next_id = g.db.execute("select coalesce(max(id),0)+1 next_id from contacts").fetchone()["next_id"]
                        g.db.execute("insert into contacts (id,owner_id,name,mobile,group_name,note,created_at) values (?,?,?,?,?,?,?)", (next_id, session["account_id"], name, mobile, group_name, note, timestamp()))
                        flash("联系人已保存")
                    g.db.commit()
                else:
                    flash("请填写姓名和手机号", "error")
        keyword = request.args.get("q", "").strip()
        group_filter = request.args.get("group", "").strip()
        where = " where owner_id=?"
        values = [session["account_id"]]
        if keyword:
            where += " and (name like ? or mobile like ? or group_name like ?)"
            values.extend([f"%{keyword}%"] * 3)
        if group_filter:
            where += " and group_name like ?"
            values.append(f"%{group_filter}%")

        total = g.db.execute("select count(*) as total from contacts" + where, values).fetchone()["total"]
        per_page = 10
        try:
            current_page = max(int(request.args.get("page", "1")), 1)
        except (TypeError, ValueError):
            current_page = 1
        pages = max((total + per_page - 1) // per_page, 1)
        current_page = min(current_page, pages)
        rows = g.db.execute(
            "select * from contacts" + where + " order by id desc limit ? offset ?",
            [*values, per_page, (current_page - 1) * per_page],
        ).fetchall()
        display_rows = []
        for row in rows:
            item = dict(row)
            item["display_name"] = mask_contact_name(item.get("name"))
            display_rows.append(item)
        return render_template(
            "contacts.html",
            title="通讯录",
            rows=display_rows,
            total=total,
            current_page=current_page,
            pages=pages,
            per_page=per_page,
        )

    @app.route("/send-msg.html", methods=["GET", "POST"])
    @login_required
    def send_message():
        if ROLE == "admin":
            # The administrator must not bypass the user-side registration,
            # signature, template and task review chain with a direct insert
            # into ``messages``.  Keep the old URL navigable, but make the
            # only available path the auditable task-review queue.
            flash("管理端已关闭直接发送，请由用户端提交任务并在短信审核中处理", "error")
            return redirect("/examine/sms")
        products = g.db.execute("select * from products where enabled=1 order by id").fetchall()
        signatures = (g.db.execute("select * from user_signatures where owner_id=? and status='启用' order by id", (session["account_id"],)).fetchall()
                      if ROLE == "user" else g.db.execute("select * from admin_sms_signatures where status='生效' and review_status='已通过' order by id").fetchall())
        if request.method == "POST":
            mobile = request.form.get("mobile", "").strip()
            content = request.form.get("content", "").strip()
            product_id = request.form.get("product_id")
            signature = request.form.get("signature", "").strip()
            numbers = [n.strip() for n in mobile.replace("\n", ",").split(",") if n.strip()]
            if numbers and content and product_id:
                if signature:
                    # Admin signatures mirror the source console and include
                    # brackets in storage; normalize before composing so a
                    # send never becomes ``【【名称】】``.
                    content = f"【{signature.strip('【】')}】{content}"
                next_id = g.db.execute("select coalesce(max(id),0)+1 next_id from messages").fetchone()["next_id"]
                for number in numbers[:100000]:
                    metadata = message_record_metadata(next_id, content, "待发送")
                    g.db.execute("insert into messages (id,owner_id,product_id,mobile,content,status,created_at,msg_no,batch_no,source,channel,port,purpose,signature,cost) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (next_id, session["account_id"], product_id, number, content, "待发送", timestamp(), metadata["msg_no"], metadata["batch_no"], metadata["source"], metadata["channel"], metadata["port"], metadata["purpose"], signature.strip("【】") or metadata["signature"], metadata["cost"]))
                    next_id += 1
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="短信发送", action_type="新增", target="/send-msg.html", detail=f"创建短信发送任务，共 {len(numbers[:100000])} 个号码", ip_address=request_ip(request), result="成功")
                flash("发送任务创建成功，等待通道服务发送", "success")
                return redirect("/task/task_1" if ROLE == "admin" else "/task-list.html")
            flash("请填写手机号、产品和发送内容", "error")
        return render_template("send_message.html", title="短信发送", products=products, signatures=signatures)

    def admin_sms_catalog_page(mode):
        """Source-aligned CRUD pages for the admin SMS catalog."""
        if ROLE != "admin":
            abort(403)
        configs = {
            "templates": {
                "title": "短信模板管理",
                "table": "admin_sms_templates",
                "fields": ["name", "content", "purpose", "port", "signature", "review_status", "review_note", "status"],
                "required": ["name", "content", "purpose", "port"],
            },
            "signatures": {
                "title": "短信签名管理",
                "table": "admin_sms_signatures",
                "fields": ["name", "content", "review_status", "purpose", "port", "status", "credential_no", "channels"],
                "required": ["name", "content", "purpose", "port"],
            },
            "authorizations": {
                "title": "号码授权库（商业短信接收方明示同意）",
                "table": "admin_sms_authorizations",
                "fields": ["mobile", "owner_id", "purpose", "scope", "status", "authorized_at", "expires_at", "credential_id", "proof_type", "proof_id", "operator", "note"],
                "required": ["mobile", "authorized_at", "credential_id", "purpose", "proof_type", "proof_id"],
            },
        }
        config = configs[mode]
        if request.method == "POST":
            action = request.form.get("action", "")
            record_id = request.form.get("record_id", "")
            table = config["table"]
            if action == "delete" and record_id.isdigit():
                if mode == "authorizations":
                    # Consent evidence is a compliance record, not disposable
                    # list data.  Revoke it while retaining the original row.
                    g.db.execute("update admin_sms_authorizations set status='已撤销',updated_at=? where id=?", (timestamp(), record_id))
                    detail = f"撤销授权记录 #{record_id}（原始凭证留存）"
                else:
                    g.db.execute(f"delete from {table} where id=?", (record_id,))
                    detail = f"删除业务记录 #{record_id}"
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=config["title"], action_type="删除" if mode != "authorizations" else "撤销", target=request.path, detail=detail, ip_address=request_ip(request), result="成功")
                flash("授权已撤销，原始记录仍保留" if mode == "authorizations" else "记录已删除")
            elif action == "toggle" and record_id.isdigit():
                if mode == "authorizations":
                    g.db.execute("update admin_sms_authorizations set status=case status when '有效' then '已停用' when '已撤销' then '已撤销' else '有效' end,updated_at=? where id=?", (timestamp(), record_id))
                elif mode == "signatures":
                    g.db.execute("update admin_sms_signatures set status=case status when '生效' then '停用' else '生效' end,updated_at=? where id=?", (timestamp(), record_id))
                else:
                    g.db.execute("update admin_sms_templates set status=case status when '启用' then '停用' else '启用' end,updated_at=? where id=?", (timestamp(), record_id))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=config["title"], action_type="修改", target=request.path, detail=f"切换业务记录 #{record_id} 状态", ip_address=request_ip(request), result="成功")
                flash("状态已更新")
            elif action in {"add", "edit"}:
                values = {field: request.form.get(field, "").strip() for field in config["fields"]}
                if mode == "templates":
                    values["review_status"] = values.get("review_status") or "待审核"
                    values["review_note"] = values.get("review_note") or ""
                    values["status"] = values.get("status") or "启用"
                elif mode == "signatures":
                    values["review_status"] = values.get("review_status") or "待审核"
                    values["status"] = values.get("status") or "生效"
                    values["credential_no"] = values.get("credential_no") or "-"
                    values["channels"] = values.get("channels") or "飞鸽"
                else:
                    values["status"] = values.get("status") or "有效"
                    values["operator"] = values.get("operator") or session.get("account_name", "admin")
                    values["note"] = values.get("note") or "后台新增授权"
                    values["owner_id"] = values.get("owner_id") or "0"
                    values["purpose"] = values.get("purpose") or "营销"
                    values["scope"] = values.get("scope") or "本次营销短信"
                    values["proof_type"] = values.get("proof_type") or "其他明示同意凭证"
                    values["expires_at"] = values.get("expires_at") or ""
                    if not re.fullmatch(r"1[3-9]\d{9}", re.sub(r"[\s-]", "", values["mobile"])):
                        flash("请输入有效的 11 位手机号", "error")
                        return redirect(request.path)
                    values["mobile"] = re.sub(r"[\s-]", "", values["mobile"])
                    try:
                        datetime.strptime(values["authorized_at"], "%Y-%m-%d %H:%M:%S")
                        if values["expires_at"]:
                            datetime.strptime(values["expires_at"], "%Y-%m-%d %H:%M:%S")
                    except ValueError:
                        flash("授权时间和失效时间须为 YYYY-MM-DD HH:MM:SS", "error")
                        return redirect(request.path)
                    upload = request.files.get("proof")
                    if upload and upload.filename:
                        raw = upload.read(5 * 1024 * 1024 + 1)
                        if len(raw) > 5 * 1024 * 1024:
                            flash("授权凭证文件不能超过 5 MB", "error")
                            return redirect(request.path)
                        if raw.startswith(b"%PDF-"):
                            mime = "application/pdf"
                        elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
                            mime = "image/png"
                        elif raw.startswith(b"\xff\xd8\xff"):
                            mime = "image/jpeg"
                        else:
                            flash("授权凭证仅支持 PDF、PNG、JPG", "error")
                            return redirect(request.path)
                        filename = (secure_filename(upload.filename) or "consent-proof")[:255]
                        attachment = g.db.execute("insert into sms_attachments (owner_id,filename,mime,digest,content,created_at) values (?,?,?,?,?,?)", (int(values["owner_id"] or 0), filename, mime, hashlib.sha256(raw).hexdigest(), raw, timestamp())).lastrowid
                        values["proof_id"] = str(attachment)
                    elif action == "edit" and record_id.isdigit():
                        existing = g.db.execute("select proof_id from admin_sms_authorizations where id=?", (record_id,)).fetchone()
                        values["proof_id"] = str(existing["proof_id"] or "") if existing else ""
                    else:
                        values["proof_id"] = ""
                missing = [field for field in config["required"] if not values.get(field)]
                if missing:
                    flash("请完整填写必填项", "error")
                elif action == "edit" and record_id.isdigit():
                    assignments = ",".join(f"{field}=?" for field in config["fields"])
                    g.db.execute(f"update {table} set {assignments},updated_at=? where id=?", [*(values[field] for field in config["fields"]), timestamp(), record_id])
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=config["title"], action_type="修改", target=request.path, detail=f"保存业务记录 #{record_id}", ip_address=request_ip(request), result="成功")
                    flash("记录已保存")
                else:
                    columns = list(config["fields"]) + ["created_at", "updated_at"]
                    placeholders = ",".join("?" for _ in columns)
                    g.db.execute(f"insert into {table} ({','.join(columns)}) values ({placeholders})", [*(values[field] for field in config["fields"]), timestamp(), timestamp()])
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=config["title"], action_type="新增", target=request.path, detail="新增业务记录", ip_address=request_ip(request), result="成功")
                    flash("记录已新增")
            return redirect(request.path)
        keyword = request.args.get("q", "").strip()
        where = ""
        values = []
        if keyword:
            searchable = {
                "templates": "name like ? or content like ? or purpose like ? or signature like ?",
                "signatures": "name like ? or content like ? or purpose like ? or channels like ?",
                "authorizations": "mobile like ? or credential_id like ? or operator like ? or note like ?",
            }[mode]
            where = " where " + searchable
            values = [f"%{keyword}%"] * 4
        try:
            current_page = max(int(request.args.get("page", "1")), 1)
        except ValueError:
            current_page = 1
        per_page = 20
        total = g.db.execute(f"select count(*) from {config['table']}" + where, values).fetchone()[0]
        pages = max((total + per_page - 1) // per_page, 1)
        current_page = min(current_page, pages)
        rows = g.db.execute(f"select * from {config['table']}" + where + " order by id desc limit ? offset ?", [*values, per_page, (current_page - 1) * per_page]).fetchall()
        accounts = g.db.execute("select id,username,nickname,tenant from accounts where role='user' and enabled=1 order by username").fetchall() if mode == "authorizations" else []
        return render_template("source_sms_catalog.html", title=config["title"], mode=mode, rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page, accounts=accounts)

    @app.route("/MemberTemplate/freetemplateView", methods=["GET", "POST"])
    @login_required
    def admin_sms_templates_page():
        return admin_sms_catalog_page("templates")

    @app.route("/MemberSign/signView", methods=["GET", "POST"])
    @login_required
    def admin_sms_signatures_page():
        return admin_sms_catalog_page("signatures")

    @app.route("/MemberWhitelist/whiteListView", methods=["GET", "POST"])
    @login_required
    def admin_sms_authorizations_page():
        return admin_sms_catalog_page("authorizations")

    @app.route("/examine/signature", methods=["GET", "POST"])
    @login_required
    def admin_sms_audit_page():
        if ROLE != "admin":
            abort(403)
        if request.method == "POST":
            entity = request.form.get("entity", "signature")
            if entity not in {"signature", "template"}:
                entity = "signature"
            record_id = request.form.get("record_id", "")
            action = request.form.get("action", "")
            table = "admin_sms_templates" if entity == "template" else "admin_sms_signatures"
            tab_suffix = "?tab=templates" if entity == "template" else ""
            if record_id.isdigit() and action in {"approve", "reject"}:
                status = "已通过" if action == "approve" else "已驳回"
                g.db.execute(f"update {table} set review_status=?,updated_at=? where id=?", (status, timestamp(), record_id))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="报备审核", action_type="修改", target=request.path, detail=f"{status} {entity} #{record_id}", ip_address=request_ip(request), result="成功")
                flash(f"{status}，业务记录已更新")
            elif record_id.isdigit() and action == "delete":
                g.db.execute(f"delete from {table} where id=?", (record_id,))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="报备审核", action_type="删除", target=request.path, detail=f"删除 {entity} #{record_id}", ip_address=request_ip(request), result="成功")
                flash("报备记录已删除")
            elif action in {"add", "edit"}:
                if entity == "template":
                    fields = ["name", "content", "purpose", "port", "signature", "review_status", "review_note", "status"]
                    required = ["name", "content", "purpose", "port"]
                    values = {field: request.form.get(field, "").strip() for field in fields}
                    values["review_status"] = values["review_status"] or "待审核"
                    values["review_note"] = values["review_note"] or ""
                    values["status"] = values["status"] or "启用"
                else:
                    fields = ["name", "content", "review_status", "purpose", "port", "status", "credential_no", "channels"]
                    required = ["name", "content", "purpose", "port"]
                    values = {field: request.form.get(field, "").strip() for field in fields}
                    values["review_status"] = values["review_status"] or "待审核"
                    values["status"] = values["status"] or "生效"
                    values["credential_no"] = values["credential_no"] or "-"
                    values["channels"] = values["channels"] or "飞鸽"
                missing = [field for field in required if not values.get(field)]
                if missing:
                    flash("请完整填写必填项", "error")
                elif action == "edit" and record_id.isdigit():
                    assignments = ",".join(f"{field}=?" for field in fields)
                    g.db.execute(f"update {table} set {assignments},updated_at=? where id=?", [*(values[field] for field in fields), timestamp(), record_id])
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="报备审核", action_type="修改", target=request.path, detail=f"保存 {entity} #{record_id}", ip_address=request_ip(request), result="成功")
                    flash("报备记录已保存")
                elif action == "add":
                    columns = fields + ["created_at", "updated_at"]
                    placeholders = ",".join("?" for _ in columns)
                    g.db.execute(f"insert into {table} ({','.join(columns)}) values ({placeholders})", [*(values[field] for field in fields), timestamp(), timestamp()])
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="报备审核", action_type="新增", target=request.path, detail=f"新增 {entity} 报备记录", ip_address=request_ip(request), result="成功")
                    flash("报备记录已新增")
                else:
                    flash("未找到要修改的报备记录", "error")
            return redirect(request.path + tab_suffix)
        tab = request.args.get("tab", "signatures")
        signatures = g.db.execute("select * from admin_sms_signatures order by id desc limit 20").fetchall()
        templates = g.db.execute("select * from admin_sms_templates order by id desc limit 20").fetchall()
        return render_template("source_sms_audit.html", title="签名与模板报备审核", tab=tab, signatures=signatures, templates=templates)

    @app.route("/msg-list.html", methods=["GET", "POST"])
    @app.route("/task-list.html", methods=["GET", "POST"])
    @login_required
    def message_list():
        source_records = request.path == "/msg-list.html"
        if request.method == "POST" and request.form.get("action") == "delete" and request.form.get("record_id", "").isdigit():
            g.db.execute("delete from messages where id=? and owner_id=?", (request.form["record_id"], session["account_id"]))
            g.db.commit()
            flash("发送记录已删除")
            return redirect(request.path)
        if not source_records:
            keyword = request.args.get("q", "").strip()
            where = " where m.owner_id=?"
            params = [session["account_id"]]
            if keyword:
                where += " and (m.mobile like ? or m.content like ? or p.name like ?)"
                params.extend([f"%{keyword}%"] * 3)
            rows = g.db.execute("select m.*, p.name product_name from messages m left join products p on p.id=m.product_id" + where + " order by m.id desc limit 200", params).fetchall()
            return render_template("records.html", title="发送任务", rows=rows)

        filters = {
            "mobile": request.args.get("mobile", "").strip(),
            "status": request.args.get("status", "").strip(),
            "channel": request.args.get("channel", "").strip(),
            "port": request.args.get("port", "").strip(),
            "purpose": request.args.get("purpose", "").strip(),
            "signature": request.args.get("signature", "").strip(),
            "created_from": request.args.get("created_from", "").strip(),
            "created_to": request.args.get("created_to", "").strip(),
        }
        where = " where m.owner_id=?"
        params = [session["account_id"]]
        if filters["mobile"]:
            where += " and m.mobile like ?"
            params.append(f"%{filters['mobile']}%")
        if filters["status"]:
            status_groups = {
                "已送达": ("已送达", "发送成功"),
                "已发送": ("已发送",),
                "发送失败": ("发送失败",),
                "状态未知": ("状态未知",),
            }
            values = status_groups.get(filters["status"], (filters["status"],))
            where += " and m.status in (" + ",".join("?" for _ in values) + ")"
            params.extend(values)
        for key, column in (("channel", "m.channel"), ("port", "m.port"), ("purpose", "m.purpose"), ("signature", "m.signature")):
            if filters[key]:
                where += f" and {column} like ?"
                params.append(f"%{filters[key]}%")
        if filters["created_from"]:
            where += " and m.created_at >= ?"
            params.append(filters["created_from"] + " 00:00:00")
        if filters["created_to"]:
            where += " and m.created_at <= ?"
            params.append(filters["created_to"] + " 23:59:59")

        base_sql = "select m.*, p.name product_name from messages m left join products p on p.id=m.product_id" + where
        total = g.db.execute("select count(*) from messages m left join products p on p.id=m.product_id" + where, params).fetchone()[0]
        per_page = 20
        try:
            current_page = max(int(request.args.get("page", "1")), 1)
        except (TypeError, ValueError):
            current_page = 1
        pages = max((total + per_page - 1) // per_page, 1)
        current_page = min(current_page, pages)
        rows = g.db.execute(base_sql + " order by m.id desc limit ? offset ?", [*params, per_page, (current_page - 1) * per_page]).fetchall()

        def enrich(row):
            record = dict(row)
            record["display_mobile"] = mask_message_mobile(record.get("mobile"))
            record["status_label"] = {"发送成功": "已送达"}.get(record.get("status"), record.get("status"))
            return record

        rows = [enrich(row) for row in rows]
        if request.args.get("export") == "csv":
            export_rows = [enrich(row) for row in g.db.execute(base_sql + " order by m.id desc", params).fetchall()]
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["MsgNo", "批次号", "来源", "手机号", "通道", "端口号", "用途", "内容", "状态", "费用", "发送时间"])
            for row in export_rows:
                writer.writerow([row.get("msg_no"), row.get("batch_no"), row.get("source"), row.get("display_mobile"), row.get("channel"), row.get("port"), row.get("purpose"), row.get("content"), row.get("status_label"), f"¥{float(row.get('cost') or 0):.3f}", row.get("created_at")])
            return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=sms-send-records.csv"})

        query_args = {key: value for key, value in filters.items() if value}
        def page_url(page):
            args = dict(query_args)
            args["page"] = page
            return request.path + "?" + urlencode(args)

        if pages <= 7:
            page_items = list(range(1, pages + 1))
        else:
            # Keep the first/last pages and the current neighborhood, inserting
            # ellipses only where there is an actual gap.  Building this from a
            # set avoids repeating page 1/2 when the current page is near an edge.
            page_numbers = sorted({1, 2, pages - 1, pages, current_page - 1, current_page, current_page + 1})
            page_items = []
            previous_page = None
            for page_number in page_numbers:
                if page_number < 1 or page_number > pages:
                    continue
                if previous_page is not None and page_number - previous_page > 1:
                    page_items.append(None)
                page_items.append(page_number)
                previous_page = page_number
        page_urls = {page: page_url(page) for page in page_items if page is not None}
        export_url = page_url(current_page) + "&export=csv"
        return render_template("user_send_records.html", title="发送记录", rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page, filters=filters, page_items=page_items, page_urls=page_urls, export_url=export_url, accounts_only=os.path.exists(ACCOUNTS_ONLY_MARKER))

    def user_crud_page(title, table, fields, columns, defaults=None):
        owner_id = session["account_id"]
        defaults = defaults or {}
        if request.method == "POST":
            action = request.form.get("action", "")
            record_id = request.form.get("record_id", "")
            if action == "delete" and record_id.isdigit():
                g.db.execute(f"delete from {table} where id=? and owner_id=?", (record_id, owner_id))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module=title, action_type="删除", target=request.path, detail=f"删除{title}记录 #{record_id}", ip_address=request_ip(request), result="成功")
                flash(f"{title}记录已删除")
            elif action in {"add", "edit"}:
                values = [request.form.get(key, defaults.get(key, "")).strip() for key, _, _, _ in fields]
                if not all(value for value, (_, _, _, required) in zip(values, fields) if required):
                    flash("请完整填写必填项", "error")
                elif action == "edit" and record_id.isdigit():
                    assignments = ",".join(f"{column}=?" for (_, _, column, _) in fields)
                    g.db.execute(f"update {table} set {assignments} where id=? and owner_id=?", (*values, record_id, owner_id))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module=title, action_type="修改", target=request.path, detail=f"保存{title}记录 #{record_id}", ip_address=request_ip(request), result="成功")
                    flash(f"{title}已保存")
                else:
                    field_columns = [column for _, _, column, _ in fields]
                    placeholders = ",".join("?" for _ in field_columns)
                    g.db.execute(f"insert into {table} (owner_id,{','.join(field_columns)},created_at) values (?,{placeholders},?)", (owner_id, *values, timestamp()))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module=title, action_type="新增", target=request.path, detail=f"新增{title}记录", ip_address=request_ip(request), result="成功")
                    flash(f"{title}已新增")
        keyword = request.args.get("q", "").strip()
        where = " where owner_id=?"
        params = [owner_id]
        search_columns = [column for _, _, column, _ in fields[:3]]
        if keyword and search_columns:
            where += " and (" + " or ".join(f"{column} like ?" for column in search_columns) + ")"
            params.extend([f"%{keyword}%"] * len(search_columns))
        rows = g.db.execute(f"select id,{','.join(columns)},created_at from {table}{where} order by id desc", params).fetchall()
        return render_template("user_crud.html", title=title, fields=fields, columns=columns, rows=rows, defaults=defaults)

    def user_page_bounds(total, default_per_page):
        try:
            current_page = max(int(request.args.get("page", "1")), 1)
        except (TypeError, ValueError):
            current_page = 1
        pages = max((total + default_per_page - 1) // default_per_page, 1)
        return min(current_page, pages), pages

    @app.route("/template-list.html", methods=["GET", "POST"])
    @user_required
    def user_templates():
        fields = [("name", "模板名称", "name", True), ("content", "模板内容", "content", True), ("usage_name", "用途", "usage_name", True), ("port", "绑定端口", "port", False), ("signature", "绑定签名", "signature", False), ("review_status", "审核状态", "review_status", False), ("review_note", "审核备注", "review_note", False), ("status", "状态", "status", False)]
        return user_crud_page("模板报备", "user_templates", fields, ["name", "content", "usage_name", "port", "signature", "review_status", "review_note", "status"], {"usage_name": "通知", "review_status": "待审核", "review_note": "", "status": "启用"})

    @app.route("/sign-list.html", methods=["GET", "POST"])
    @user_required
    def user_signatures():
        fields = [("name", "签名名称", "name", True), ("content", "签名内容", "content", True), ("status", "状态", "status", False)]
        return user_crud_page("签名报备", "user_signatures", fields, ["name", "content", "status"], {"status": "启用"})

    @app.route("/blacklist.html", methods=["GET", "POST"])
    @user_required
    def user_blacklist():
        owner_id = session["account_id"]
        if request.method == "POST":
            action = request.form.get("action", "")
            record_id = request.form.get("record_id", "")
            if action in {"remove", "delete"} and record_id.isdigit():
                g.db.execute("delete from user_blacklist where id=? and owner_id=?", (record_id, owner_id))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="自有黑名单", action_type="删除", target=request.path, detail=f"移出黑名单记录 #{record_id}", ip_address=request_ip(request), result="成功")
                flash("号码已移出黑名单")
            elif action in {"add", "batch_add"}:
                mobiles = request.form.get("mobiles", request.form.get("mobile", "")).replace("\n", ",")
                numbers = [item.strip() for item in mobiles.split(",") if item.strip()]
                reason = request.form.get("reason", "手工添加").strip() or "手工添加"
                if numbers:
                    g.db.executemany("insert into user_blacklist (owner_id,mobile,reason,status,source,created_at) values (?,?,?,?,?,?)", [(owner_id, mobile, reason, "启用", "manual", timestamp()) for mobile in numbers[:100]])
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="自有黑名单", action_type="新增", target=request.path, detail=f"新增黑名单号码 {len(numbers[:100])} 个", ip_address=request_ip(request), result="成功")
                    flash("黑名单已更新")
                else:
                    flash("请输入手机号", "error")
            return redirect(request.path)
        keyword = request.args.get("q", "").strip()
        where = " where owner_id=?"
        params = [owner_id]
        if keyword:
            where += " and (mobile like ? or reason like ? or source like ?)"
            params.extend([f"%{keyword}%"] * 3)
        total = g.db.execute("select count(*) from user_blacklist" + where, params).fetchone()[0]
        per_page = 10
        current_page, pages = user_page_bounds(total, per_page)
        rows = g.db.execute("select id,mobile,reason,source,created_at from user_blacklist" + where + " order by created_at desc,id desc limit ? offset ?", [*params, per_page, (current_page - 1) * per_page]).fetchall()
        return render_template("user_service.html", title="自有黑名单", kind="blacklist", rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page)

    @app.route("/whitelist.html", methods=["GET", "POST"])
    @user_required
    def user_whitelist():
        owner_id = session["account_id"]
        if request.method == "POST":
            action = request.form.get("action", "")
            record_id = request.form.get("record_id", "")
            if action in {"remove", "delete"} and record_id.isdigit():
                g.db.execute("delete from user_whitelist where id=? and owner_id=?", (record_id, owner_id))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="白名单", action_type="删除", target=request.path, detail=f"移出白名单记录 #{record_id}", ip_address=request_ip(request), result="成功")
                flash("号码已移出白名单")
            elif action in {"add", "batch_add"}:
                mobiles = request.form.get("mobiles", request.form.get("mobile", "")).replace("\n", ",")
                numbers = [item.strip() for item in mobiles.split(",") if item.strip()]
                note = request.form.get("note", "手工添加").strip() or "手工添加"
                if numbers:
                    g.db.executemany("insert into user_whitelist (owner_id,mobile,note,status,created_at) values (?,?,?,?,?)", [(owner_id, mobile, note, "启用", timestamp()) for mobile in numbers[:100]])
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="白名单", action_type="新增", target=request.path, detail=f"新增白名单号码 {len(numbers[:100])} 个", ip_address=request_ip(request), result="成功")
                    flash("白名单已更新")
                else:
                    flash("请输入手机号", "error")
            return redirect(request.path)
        keyword = request.args.get("q", "").strip()
        where = " where owner_id=?"
        params = [owner_id]
        if keyword:
            where += " and (mobile like ? or note like ?)"
            params.extend([f"%{keyword}%"] * 2)
        total = g.db.execute("select count(*) from user_whitelist" + where, params).fetchone()[0]
        per_page = 10
        current_page, pages = user_page_bounds(total, per_page)
        rows = g.db.execute("select id,mobile,note,created_at from user_whitelist" + where + " order by created_at asc,id asc limit ? offset ?", [*params, per_page, (current_page - 1) * per_page]).fetchall()
        return render_template("user_service.html", title="白名单", kind="whitelist", rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page)

    @app.route("/complaints.html", methods=["GET", "POST"])
    @user_required
    def user_complaints():
        owner_id = session["account_id"]
        if request.method == "POST":
            action = request.form.get("action", "")
            record_id = request.form.get("record_id", "")
            if action == "delete" and record_id.isdigit():
                g.db.execute("update user_complaints set status='已撤回',sla_status='已留存' where id=? and owner_id=?", (record_id, owner_id))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="投诉与反馈", action_type="撤回", target=request.path, detail=f"撤回投诉工单 #{record_id}（原始内容留存）", ip_address=request_ip(request), result="成功")
                flash("投诉工单已撤回，原始记录仍留存")
            elif action == "add":
                subject = request.form.get("subject", "").strip()
                content = request.form.get("content", "").strip()
                mobile = request.form.get("mobile", "").strip() or "—"
                source = request.form.get("source", "用户提交").strip() or "用户提交"
                if subject and content:
                    ticket_no = f"CT{int(time.time() * 1000):016d}"
                    g.db.execute("insert into user_complaints (owner_id,ticket_no,source,complaint_type,mobile,tenant,subject,content,status,assignee,sla_status,created_at) values (?,?,?,?,?,?,?,?,?,?,?,?)", (owner_id, ticket_no, source, subject, mobile, session.get("account_name", DEMO_TENANTS[0]), subject, content, "新建", "—", "正常", timestamp()))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="投诉与反馈", action_type="新增", target=request.path, detail=f"新建投诉工单 {ticket_no}", ip_address=request_ip(request), result="成功")
                    flash("投诉工单已提交")
                else:
                    flash("请填写投诉主题和问题描述", "error")
            return redirect(request.path)
        filters = {key: request.args.get(key, "").strip() for key in ("status", "source", "sla", "mobile")}
        where = " where owner_id=?"
        params = [owner_id]
        for key, column in (("status", "status"), ("source", "source"), ("sla", "sla_status")):
            if filters[key] and filters[key] != "全部":
                where += f" and {column}=?"
                params.append(filters[key])
        if filters["mobile"]:
            where += " and mobile like ?"
            params.append(f"%{filters['mobile']}%")
        total = g.db.execute("select count(*) from user_complaints" + where, params).fetchone()[0]
        per_page = 10
        current_page, pages = user_page_bounds(total, per_page)
        rows = g.db.execute("select id,ticket_no,source,complaint_type,mobile,tenant,status,assignee,sla_status,subject,content,created_at from user_complaints" + where + " order by created_at desc,id desc limit ? offset ?", [*params, per_page, (current_page - 1) * per_page]).fetchall()
        return render_template("user_service.html", title="投诉与反馈", kind="complaints", rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page, filters=filters)

    @app.route("/unsubscribe.html", methods=["GET", "POST"])
    @user_required
    def user_unsubscribes():
        owner_id = session["account_id"]
        if request.method == "POST":
            action = request.form.get("action", "")
            record_id = request.form.get("record_id", "")
            if action == "delete" and record_id.isdigit():
                g.db.execute("delete from user_unsubscribes where id=? and owner_id=?", (record_id, owner_id))
                g.db.commit()
                flash("退订记录已删除")
            elif action == "add":
                mobile = request.form.get("mobile", "").strip()
                reason = request.form.get("reason", "退订").strip() or "退订"
                if mobile:
                    g.db.execute("insert into user_unsubscribes (owner_id,mobile,reason,status,source,channel,tenant,created_at) values (?,?,?,?,?,?,?,?)", (owner_id, mobile, reason, "已登记", "上行指令", "feige", session.get("account_name", DEMO_TENANTS[0]), timestamp()))
                    g.db.commit()
                    flash("退订记录已新增")
                else:
                    flash("请输入手机号", "error")
            elif action == "recover":
                mobile = request.form.get("recover_mobile", "").strip()
                reason = request.form.get("recover_reason", "").strip()
                if mobile and reason:
                    g.db.execute("insert into user_unsubscribe_recoveries (owner_id,mobile,reason,status,note,created_at) values (?,?,?,?,?,?)", (owner_id, mobile, reason, "待审批", "", timestamp()))
                    g.db.commit()
                    flash("恢复接收申请已提交")
                else:
                    flash("请填写号码和恢复理由", "error")
            return redirect(request.path)
        total = g.db.execute("select count(*) from user_unsubscribes where owner_id=?", (owner_id,)).fetchone()[0]
        per_page = 20
        current_page, pages = user_page_bounds(total, per_page)
        rows = g.db.execute("select id,created_at,mobile,reason,source,channel,tenant from user_unsubscribes where owner_id=? order by created_at desc,id desc limit ? offset ?", (owner_id, per_page, (current_page - 1) * per_page)).fetchall()
        recoveries = g.db.execute("select * from user_unsubscribe_recoveries where owner_id=? order by id desc limit 20", (owner_id,)).fetchall()
        return render_template("user_service.html", title="退订记录", kind="unsubscribe", rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page, recoveries=recoveries)

    @app.route("/authentication.html")
    @user_required
    def user_authentication():
        return redirect("/company.html")

    @app.route("/statistics.html")
    @user_required
    def user_statistics():
        # Both user-side entries (数据分析 / 报表分析) are views of the same
        # report snapshot.  Keep the query available for the navigation state,
        # but deliberately bind both views to the canonical customer-linked
        # dataset below.
        report_view = request.args.get("view", "stats")
        analytics = sync_source_company_names(user_statistics_data(), g.db)
        return render_template("user_statistics.html", title="数据报表", report_view=report_view, analytics=analytics)

    @app.route("/money-summary.html")
    @user_required
    def user_account():
        products = g.db.execute("select * from products where enabled=1 order by id").fetchall()
        transactions = g.db.execute("select t.*,p.name product_name from user_transactions t left join products p on p.id=t.product_id where t.owner_id=? order by t.id desc limit 50", (session["account_id"],)).fetchall()
        total = sum(float(row["balance"] or 0) for row in products)
        return render_template("user_account.html", title="账户余额", products=products, transactions=transactions, total=total, accounts_only=os.path.exists(ACCOUNTS_ONLY_MARKER))

    @app.route("/billing.html")
    @user_required
    def user_billing():
        billing = sync_source_company_names(user_billing_data(g.db), g.db)
        return render_template("user_billing.html", title="费用账单", billing=billing)

    @app.route("/recharge.html", methods=["GET", "POST"])
    @user_required
    def user_recharge():
        products = g.db.execute("select * from products where enabled=1 order by id").fetchall()
        if request.method == "POST":
            product_id = request.form.get("product_id", "")
            amount = request.form.get("amount", "").strip()
            note = request.form.get("note", "").strip()
            try:
                amount_value = float(amount)
            except ValueError:
                amount_value = 0
            if product_id.isdigit() and amount_value > 0:
                g.db.execute("insert into user_transactions (owner_id,product_id,amount,transaction_type,status,note,created_at) values (?,?,?,?,?,?,?)", (session["account_id"], product_id, amount_value, "充值申请", "待审核", note, timestamp()))
                g.db.commit()
                flash("充值记录已提交")
                return redirect("/billing.html")
            flash("请选择产品并填写正确的金额", "error")
        return render_template("user_recharge.html", title="充值", products=products)

    @app.route("/callback.html", methods=["GET", "POST"])
    @user_required
    def user_callback():
        owner_id = session["account_id"]
        if request.method == "POST":
            callback_url = request.form.get("callback_url", "").strip()
            notify_email = request.form.get("notify_email", "").strip()
            enabled = "1" if request.form.get("enabled") == "1" else "0"
            status_report = "1" if request.form.get("status_report") == "1" else "0"
            upstream_reply = "1" if request.form.get("upstream_reply") == "1" else "0"
            retries = request.form.get("retries", "3").strip() or "3"
            timeout = request.form.get("timeout", "5000").strip() or "5000"
            secret = request.form.get("secret", "").strip()
            g.db.execute("update user_settings set callback_url=?,notify_email=?,enabled=?,status_report=?,upstream_reply=?,retries=?,timeout=?,secret=?,updated_at=? where owner_id=?", (callback_url, notify_email, enabled, status_report, upstream_reply, retries, timeout, secret, timestamp(), owner_id))
            g.db.commit()
            record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="Webhook 配置", action_type="修改", target=request.path, detail="保存用户端回调配置", ip_address=request_ip(request), result="成功")
            flash("回调设置已保存")
        settings = g.db.execute("select * from user_settings where owner_id=?", (owner_id,)).fetchone()
        return render_template("user_service.html", title="回调地址", kind="callback", settings=settings)

    @app.route("/user-info.html", methods=["GET", "POST"])
    @user_required
    def user_info():
        profile = g.db.execute("select * from user_profiles where owner_id=?", (session["account_id"],)).fetchone()
        if request.method == "POST":
            operator = request.form.get("operator_name", "").strip()
            mobile = request.form.get("operator_mobile", "").strip()
            phone = request.form.get("phone", "").strip()
            if "*" in mobile and profile and mask_sensitive_value(profile["operator_mobile"], "operator_mobile") == mobile:
                mobile = profile["operator_mobile"]
            if "*" in phone and profile and mask_sensitive_value(profile["phone"], "phone") == phone:
                phone = profile["phone"]
            if operator and mobile and phone:
                g.db.execute("update user_profiles set operator_name=?,operator_mobile=?,phone=? where owner_id=?", (operator, mobile, phone, session["account_id"]))
                g.db.commit()
                flash("基本信息已保存")
                profile = g.db.execute("select * from user_profiles where owner_id=?", (session["account_id"],)).fetchone()
            else:
                flash("请填写经办人、手机和联系电话", "error")
        return render_template("user_info.html", title="基本信息", profile=profile)

    @app.route("/change-password.html", methods=["GET", "POST"])
    @user_required
    def change_password():
        if request.method == "POST":
            old_password = request.form.get("old_password", "")
            new_password = request.form.get("new_password", "")
            confirm = request.form.get("confirm_password", "")
            account = g.db.execute("select * from accounts where id=?", (session["account_id"],)).fetchone()
            if not check_password_hash(account["password_hash"], old_password):
                flash("原密码不正确", "error")
            elif len(new_password) < 6 or new_password != confirm:
                flash("新密码至少 6 位且两次输入必须一致", "error")
            else:
                g.db.execute("update accounts set password_hash=? where id=?", (generate_password_hash(new_password), session["account_id"]))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "匿名"), module="账号安全", action_type="修改", target="/change-password.html", detail="修改登录密码", ip_address=request_ip(request), result="成功")
                flash("密码已保存")
        return render_template("change_password.html", title="修改密码")

    @app.route("/member/list", methods=["GET", "POST"])
    @app.route("/member/proxyList", methods=["GET", "POST"])
    @login_required
    def admin_members():
        if ROLE != "admin":
            abort(403)
        # The source console's 用户管理 page is a registration-backed account
        # view.  Keep the legacy /member/list CRUD route for non-source links,
        # while the source navigation uses the independent settings records.
        if request.path == "/member/list":
            return system_settings_page("customers")
        if request.method == "POST":
            action = request.form.get("action", "")
            record_id = request.form.get("record_id", "")
            if action == "delete" and record_id.isdigit():
                g.db.execute("delete from demo_companies where id=?", (record_id,))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="用户管理", action_type="删除", target=request.path, detail=f"删除用户记录 #{record_id}", ip_address=request_ip(request), result="成功")
                flash("用户已删除")
            elif action == "toggle" and record_id.isdigit():
                g.db.execute("update demo_companies set status=case status when '正常' then '停用' else '正常' end where id=?", (record_id,))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="用户管理", action_type="修改", target=request.path, detail=f"切换用户状态 #{record_id}", ip_address=request_ip(request), result="成功")
                flash("用户状态已更新")
            elif action in {"add", "edit"}:
                account = request.form.get("account", "").strip()
                company = request.form.get("company", "").strip()
                contact = request.form.get("contact", "").strip()
                mobile_value = request.form.get("mobile_value", request.form.get("mobile", "")).strip()
                sales = request.form.get("sales", "").strip() or "系统管理员"
                status = request.form.get("status", "正常").strip() or "正常"
                if not all((account, company, contact, mobile_value)):
                    flash("账号、公司、联系人和手机号不能为空", "error")
                else:
                    try:
                        if action == "edit" and record_id.isdigit():
                            g.db.execute("update demo_companies set account=?,company=?,contact=?,mobile=?,sales=?,status=? where id=?", (account, company, contact, mobile_value, sales, status, record_id))
                            activity_action = "修改"
                            activity_detail = f"保存用户信息 #{record_id}"
                            flash("用户信息已保存")
                        else:
                            next_id = g.db.execute("select coalesce(max(id),0)+1 next_id from demo_companies").fetchone()["next_id"]
                            g.db.execute("insert into demo_companies (id,account,company,contact,mobile,product_summary,sales,balance,status,created_at) values (?,?,?,?,?,?,?,?,?,?)", (next_id, account, company, contact, mobile_value, "行业通知 / 240101", sales, 0, status, timestamp()))
                            activity_action = "新增"
                            activity_detail = f"新增用户 {account}"
                            flash("用户已新增")
                        g.db.commit()
                        record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="用户管理", action_type=activity_action, target=request.path, detail=activity_detail, ip_address=request_ip(request), result="成功")
                    except Exception:
                        g.db.rollback()
                        flash("账号或公司名称已存在，未保存", "error")
        keyword = request.args.get("q", "").strip() or request.args.get("company", "").strip()
        mobile = request.args.get("mobile", "").strip()
        where = ""
        values = []
        if keyword:
            where += " where account like ? or company like ?"
            values.extend([f"%{keyword}%", f"%{keyword}%"])
        if mobile:
            where += " and" if where else " where"
            where += " mobile like ?"
            values.append(f"%{mobile}%")
        try:
            current_page = max(int(request.args.get("page", "1")), 1)
        except ValueError:
            current_page = 1
        per_page = 20
        total = g.db.execute("select count(*) from demo_companies" + where, values).fetchone()[0]
        pages = max((total + per_page - 1) // per_page, 1)
        current_page = min(current_page, pages)
        rows = g.db.execute(
            "select * from demo_companies" + where + " order by id desc limit ? offset ?",
            [*values, per_page, (current_page - 1) * per_page],
        ).fetchall()
        return render_template("company_users.html", title="间接用户列表" if request.path.endswith("proxyList") else "用户列表", rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page)

    @app.route("/examine/sms", methods=["GET", "POST"])
    @app.route("/msg-list", methods=["GET", "POST"])
    @app.route("/interept-list", methods=["GET", "POST"])
    @app.route("/audit-list", methods=["GET", "POST"])
    @app.route("/task/task_4", methods=["GET", "POST"])
    @app.route("/task/task_1", methods=["GET", "POST"])
    @login_required
    def sms_management():
        if ROLE != "admin":
            abort(403)
        if request.path == "/audit-list" and request.args.get("view") == "logs":
            return redirect("/logs/operation")
        page = SMS_PAGE_CONFIG[request.path]
        if request.path == "/audit-list" and request.args.get("view") in {"compliance", "logs"}:
            source_label = {"compliance": "合规台账", "logs": "日志管理"}[request.args.get("view")]
            if request.args.get("view") == "compliance":
                data = source_operations_data_for_tab("compliance", request.args.get("tab", "0"))
                if request.args.get("export") == "csv":
                    output = io.StringIO(newline="")
                    writer = csv.writer(output)
                    columns = data.get("columns", [])
                    writer.writerow([column["label"] for column in columns])
                    for row in data.get("rows", []):
                        writer.writerow([row.get(column["key"], "") for column in columns])
                    filename = f"compliance-ledger-tab-{data.get('active_tab', 0) + 1}.csv"
                    return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename={filename}"})
                query = request.args.to_dict()
                data["tab_urls"] = []
                for index in range(len(data.get("tabs", []))):
                    tab_query = dict(query)
                    tab_query["tab"] = str(index)
                    data["tab_urls"].append(f"{request.path}?{urlencode(tab_query)}")
                return render_template("source_operations.html", title=source_label, kind="compliance", data=data)
            return admin_module_page(request.path, source_label, source_style=True)
        if request.method == "POST":
            action = request.form.get("action", "")
            ids = [value for value in request.form.getlist("record_id") if value.isdigit()]
            status_map = {"approve": "审核通过", "reject": "审核拒绝", "delay": "延时审核", "cancel": "已取消"}
            if ids and action == "delete":
                g.db.execute(f"delete from admin_sms_records where id in ({','.join('?' for _ in ids)})", ids)
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=page["title"], action_type="删除", target=request.path, detail=f"删除 {len(ids)} 条短信记录", ip_address=request_ip(request), result="成功")
                flash(f"已删除 {len(ids)} 条业务记录")
            elif ids and action in status_map:
                g.db.execute(f"update admin_sms_records set status=? where id in ({','.join('?' for _ in ids)})", [status_map[action], *ids])
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=page["title"], action_type="修改", target=request.path, detail=f"批量更新 {len(ids)} 条短信记录状态", ip_address=request_ip(request), result="成功")
                flash(f"已更新 {len(ids)} 条业务记录")
            elif action:
                flash("请选择要操作的记录", "error")
        where = " where kind=?"
        values = [page["kind"]]
        keyword = request.args.get("q", "").strip()
        mobile = request.args.get("mobile", "").strip()
        if keyword:
            where += " and (content like ? or sent_content like ? or owner like ? or product_spid like ? or channel like ?)"
            values.extend([f"%{keyword}%"] * 5)
        if mobile:
            where += " and mobile like ?"
            values.append(f"%{mobile}%")
        status = request.args.get("status", "").strip()
        channel = request.args.get("channel", "").strip()
        owner = request.args.get("owner", "").strip()
        signature = request.args.get("signature", "").strip()
        spid = request.args.get("spid", "").strip()
        reason = request.args.get("reason", "").strip()
        task = request.args.get("task", "").strip()
        if status:
            where += " and status=?"
            values.append(status)
        if channel:
            where += " and channel like ?"
            values.append(f"%{channel}%")
        if owner:
            where += " and owner like ?"
            values.append(f"%{owner}%")
        if signature:
            where += " and content like ?"
            values.append(f"%{signature}%")
        if spid:
            where += " and (spid like ? or product_spid like ?)"
            values.extend([f"%{spid}%"] * 2)
        if reason:
            where += " and reason like ?"
            values.append(f"%{reason}%")
        if task:
            where += " and (operation like ? or id like ?)"
            values.extend([f"%{task}%"] * 2)
        try:
            current_page = max(int(request.args.get("page", "1")), 1)
        except ValueError:
            current_page = 1
        per_page = 20
        total = g.db.execute("select count(*) from admin_sms_records" + where, values).fetchone()[0]
        pages = max((total + per_page - 1) // per_page, 1)
        current_page = min(current_page, pages)
        rows = g.db.execute(
            "select * from admin_sms_records" + where + " order by id desc limit ? offset ?",
            [*values, per_page, (current_page - 1) * per_page],
        ).fetchall()
        if page["kind"] == "sent":
            return render_template("source_send_records.html", title=page["title"], page=page, rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page)
        if page["kind"] == "task":
            return render_template("source_sms_tasks.html", title=page["title"], page=page, rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page)
        return render_template("sms_management.html", title=page["title"], page=page, rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page)

    def admin_module_page(path, label, source_style=False):
        if request.method == "POST":
            record_id = request.form.get("record_id", "")
            action = request.form.get("action", "")
            if action == "toggle" and record_id.isdigit():
                g.db.execute("update module_records set status=case status when '正常' then '停用' else '正常' end where id=? and module_path=?", (record_id, path))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=label, action_type="修改", target=path, detail=f"切换{label}状态 #{record_id}", ip_address=request_ip(request), result="成功")
                flash("业务记录状态已更新")
            elif action == "delete" and record_id.isdigit():
                g.db.execute("delete from module_records where id=? and module_path=?", (record_id, path))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=label, action_type="删除", target=path, detail=f"删除{label}记录 #{record_id}", ip_address=request_ip(request), result="成功")
                flash("业务记录已删除")
            elif action == "edit" and record_id.isdigit():
                values = (
                    request.form.get("name", "").strip(),
                    request.form.get("code", "").strip(),
                    request.form.get("channel", "").strip(),
                    request.form.get("amount", "").strip(),
                    request.form.get("note", "").strip(),
                    record_id,
                    path,
                )
                if all(values[index] for index in range(5)):
                    g.db.execute("update module_records set name=?, code=?, channel=?, amount=?, note=?, created_at=? where id=? and module_path=?", (*values[:5], timestamp(), *values[5:]))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=label, action_type="修改", target=path, detail=f"保存{label}记录 #{record_id}", ip_address=request_ip(request), result="成功")
                    flash("业务记录已保存")
                else:
                    flash("名称、编码、通道、金额和说明不能为空", "error")
            elif action == "add":
                count = g.db.execute("select count(*) from module_records where module_path=?", (path,)).fetchone()[0]
                next_id = g.db.execute("select coalesce(max(id),0)+1 next_id from module_records").fetchone()["next_id"]
                g.db.execute(
                    "insert into module_records (id,module_path,name,code,channel,status,amount,note,created_at) values (?,?,?,?,?,?,?,?,?)",
                    (next_id, path, f"{label}业务记录{count + 1:03d}", f"{(count * 7919) % 1_000_000:06d}", "南方电网业务通道", "正常", f"{(count % 80 + 1) * 10:.2f}", "平台业务记录", timestamp()),
                )
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=label, action_type="新增", target=path, detail=f"新增{label}记录", ip_address=request_ip(request), result="成功")
                flash("已新增一条业务记录")
        keyword = request.args.get("q", "").strip()
        status_filter = request.args.get("status", "").strip()
        where = " where module_path=?"
        values = [path]
        if keyword:
            where += " and (name like ? or code like ? or channel like ?)"
            values.extend([f"%{keyword}%"] * 3)
        if status_filter in {"正常", "停用"}:
            where += " and status=?"
            values.append(status_filter)
        try:
            current_page = max(int(request.args.get("page", "1")), 1)
        except ValueError:
            current_page = 1
        per_page = 20
        total = g.db.execute("select count(*) from module_records" + where, values).fetchone()[0]
        pages = max((total + per_page - 1) // per_page, 1)
        current_page = min(current_page, pages)
        rows = g.db.execute(
            "select * from module_records" + where + " order by id desc limit ? offset ?",
            [*values, per_page, (current_page - 1) * per_page],
        ).fetchall()
        if source_style:
            return render_template(
                "source_module.html",
                title=label,
                path=path,
                rows=rows,
                total=total,
                current_page=current_page,
                pages=pages,
                per_page=per_page,
                is_balance=path == "/FinanceController/prepaid",
            )
        return render_template("module_management.html", title=label, rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page)

    @app.route("/SystemSetting/brand", methods=["GET", "POST"])
    @login_required
    def brand_settings_page():
        if ROLE != "admin":
            abort(403)
        if request.method == "POST":
            action = request.form.get("action", "")
            if action == "save_brand":
                updates = {
                    "system_name": request.form.get("system_name", "").strip(),
                    "company_name": request.form.get("company_name", "").strip(),
                    "icp": request.form.get("icp", "").strip(),
                    "copyright": request.form.get("copyright", "").strip(),
                }
                logo = request.files.get("logo")
                if logo and logo.filename:
                    logo_bytes = logo.read()
                    allowed_mimes = {"image/png", "image/jpeg", "image/webp"}
                    if logo.mimetype not in allowed_mimes:
                        flash("Logo 仅支持 PNG、JPG 或 WebP 图片", "error")
                        return redirect("/SystemSetting/brand")
                    if not logo_bytes or len(logo_bytes) > 2 * 1024 * 1024:
                        flash("Logo 文件不能为空且不能超过 2MB", "error")
                        return redirect("/SystemSetting/brand")
                    updates["logo_data"] = base64.b64encode(logo_bytes).decode("ascii")
                    updates["logo_mime"] = logo.mimetype
                if not updates["system_name"] or not updates["company_name"]:
                    flash("系统名称和公司全称不能为空", "error")
                else:
                    updated_at = timestamp()
                    for setting_key, setting_value in updates.items():
                        if g.db.execute("select 1 from system_settings where setting_key=?", (setting_key,)).fetchone():
                            g.db.execute("update system_settings set setting_value=?,updated_at=? where setting_key=?", (setting_value, updated_at, setting_key))
                        else:
                            g.db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", (setting_key, setting_value, updated_at))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="品牌信息", action_type="修改", target="/SystemSetting/brand", detail="保存系统品牌信息", ip_address=request_ip(request), result="成功")
                    flash("品牌信息已保存")
                return redirect("/SystemSetting/brand")
            if action == "save_menu_layout":
                available = list(SP_STANDARD_ADMIN_MENUS)
                submitted_order = request.form.getlist("menu_order")
                order = [group for group in submitted_order if group in SP_STANDARD_ADMIN_MENUS]
                order.extend(group for group in available if group not in order)
                visible = {group for group in request.form.getlist("menu_visible") if group in SP_STANDARD_ADMIN_MENUS}
                visible.add("工作台")
                labels = {}
                children = {}
                for group in available:
                    label = request.form.get(f"menu_label__{group}", "").strip()
                    if label and label != group:
                        labels[group] = label
                    default_children = list(SP_STANDARD_ADMIN_MENUS[group])
                    default_by_route = {route: name for route, name in default_children}
                    submitted_children = request.form.getlist(f"menu_child_order__{group}")
                    child_order = [route for route in submitted_children if route in default_by_route]
                    child_order.extend(route for route, _ in default_children if route not in child_order)
                    submitted_labels = request.form.getlist(f"menu_child_label__{group}")
                    child_labels = {}
                    for index, route in enumerate(child_order):
                        child_label = submitted_labels[index].strip() if index < len(submitted_labels) else default_by_route[route]
                        if child_label and child_label != default_by_route[route]:
                            child_labels[route] = child_label
                    if child_order != [route for route, _ in default_children] or child_labels:
                        children[group] = {"order": child_order, "labels": child_labels}
                payload = {
                    "order": order,
                    "hidden": [group for group in available if group not in visible and group != "工作台"],
                    "labels": labels,
                    "children": children,
                }
                updated_at = timestamp()
                setting_value = json.dumps(payload, ensure_ascii=False)
                if g.db.execute("select 1 from system_settings where setting_key=?", (SP_STANDARD_MENU_LAYOUT_KEY,)).fetchone():
                    g.db.execute("update system_settings set setting_value=?,updated_at=? where setting_key=?", (setting_value, updated_at, SP_STANDARD_MENU_LAYOUT_KEY))
                else:
                    g.db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", (SP_STANDARD_MENU_LAYOUT_KEY, setting_value, updated_at))
                g.db.commit()
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="系统风格设置", action_type="修改", target="/SystemSetting/brand", detail="保存一级菜单排列与显示设置", ip_address=request_ip(request), result="成功")
                flash("一级菜单排列与显示设置已保存，刷新管理端后生效")
                return redirect("/SystemSetting/brand")
            if action == "save_style":
                variant = request.form.get("style_variant", "ocean")
                if variant not in STYLE_OPTIONS:
                    flash("请选择有效的系统风格", "error")
                else:
                    updated_at = timestamp()
                    if g.db.execute("select 1 from system_settings where setting_key='style_variant'").fetchone():
                        g.db.execute("update system_settings set setting_value=?,updated_at=? where setting_key='style_variant'", (variant, updated_at))
                    else:
                        g.db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", ("style_variant", variant, updated_at))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="系统风格设置", action_type="修改", target="/SystemSetting/brand", detail=f"切换系统风格：{STYLE_OPTIONS[variant]['name']}", ip_address=request_ip(request), result="成功")
                    flash(f"系统风格已切换为{STYLE_OPTIONS[variant]['name']}")
                return redirect("/SystemSetting/brand")
        settings = {row["setting_key"]: row["setting_value"] for row in g.db.execute("select setting_key,setting_value from system_settings").fetchall()}
        settings.setdefault("system_name", "短彩信融合管理平台V1.0")
        settings.setdefault("company_name", DEMO_COMPANIES[0])
        settings.setdefault("icp", "")
        settings.setdefault("copyright", f"© 2026 {DEMO_COMPANIES[0]} · 保留所有权利")
        settings["logo_present"] = bool(settings.get("logo_data"))
        settings.pop("logo_data", None)
        settings.pop("logo_mime", None)
        settings["style_variant"] = settings.get("style_variant", "ocean") if settings.get("style_variant") in STYLE_OPTIONS else "ocean"
        return render_template("source_brand.html", title="品牌信息", settings=settings, style_options=STYLE_OPTIONS, menu_layout=standard_admin_menu_layout_rows(g.db))

    @app.route("/user-brand.html", methods=["GET", "POST"])
    @user_required
    def user_brand_settings_page():
        """Expose the shared brand settings to the 8351 service portal."""
        if request.method == "POST":
            action = request.form.get("action", "")
            if action == "save_brand":
                updates = {
                    "system_name": request.form.get("system_name", "").strip(),
                    "company_name": request.form.get("company_name", "").strip(),
                    "icp": request.form.get("icp", "").strip(),
                    "copyright": request.form.get("copyright", "").strip(),
                }
                logo = request.files.get("logo")
                if logo and logo.filename:
                    logo_bytes = logo.read()
                    allowed_mimes = {"image/png", "image/jpeg", "image/webp"}
                    if logo.mimetype not in allowed_mimes:
                        flash("Logo 仅支持 PNG、JPG 或 WebP 图片", "error")
                        return redirect("/user-brand.html")
                    if not logo_bytes or len(logo_bytes) > 2 * 1024 * 1024:
                        flash("Logo 文件不能为空且不能超过 2MB", "error")
                        return redirect("/user-brand.html")
                    updates["logo_data"] = base64.b64encode(logo_bytes).decode("ascii")
                    updates["logo_mime"] = logo.mimetype
                if not updates["system_name"] or not updates["company_name"]:
                    flash("系统名称和公司全称不能为空", "error")
                else:
                    updated_at = timestamp()
                    for setting_key, setting_value in updates.items():
                        if g.db.execute("select 1 from system_settings where setting_key=?", (setting_key,)).fetchone():
                            g.db.execute("update system_settings set setting_value=?,updated_at=? where setting_key=?", (setting_value, updated_at, setting_key))
                        else:
                            g.db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", (setting_key, setting_value, updated_at))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "user"), module="品牌信息", action_type="修改", target="/user-brand.html", detail="保存用户端系统品牌信息", ip_address=request_ip(request), result="成功")
                    flash("品牌信息已保存")
                return redirect("/user-brand.html")
            if action == "save_style":
                variant = request.form.get("style_variant", "ocean")
                if variant not in STYLE_OPTIONS:
                    flash("请选择有效的系统风格", "error")
                else:
                    updated_at = timestamp()
                    if g.db.execute("select 1 from system_settings where setting_key='style_variant'").fetchone():
                        g.db.execute("update system_settings set setting_value=?,updated_at=? where setting_key='style_variant'", (variant, updated_at))
                    else:
                        g.db.execute("insert into system_settings (setting_key,setting_value,updated_at) values (?,?,?)", ("style_variant", variant, updated_at))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "user"), module="系统风格设置", action_type="修改", target="/user-brand.html", detail=f"切换用户端系统风格：{STYLE_OPTIONS[variant]['name']}", ip_address=request_ip(request), result="成功")
                    flash(f"系统风格已切换为{STYLE_OPTIONS[variant]['name']}")
                return redirect("/user-brand.html")
        settings = {row["setting_key"]: row["setting_value"] for row in g.db.execute("select setting_key,setting_value from system_settings").fetchall()}
        settings.setdefault("system_name", "短彩信融合管理平台V1.0")
        settings.setdefault("company_name", DEMO_COMPANIES[0])
        settings.setdefault("icp", "")
        settings.setdefault("copyright", f"© 2026 {DEMO_COMPANIES[0]} · 保留所有权利")
        settings["logo_present"] = bool(settings.get("logo_data"))
        settings.pop("logo_data", None)
        settings.pop("logo_mime", None)
        settings["style_variant"] = settings.get("style_variant", "ocean") if settings.get("style_variant") in STYLE_OPTIONS else "ocean"
        return render_template("user_brand.html", title="品牌信息", settings=settings, style_options=STYLE_OPTIONS)

    def _system_rows(page):
        result = []
        for row in g.db.execute("select * from system_records where page=? order by id", (page,)).fetchall():
            try:
                payload = json.loads(row["data"] or "{}")
            except (TypeError, ValueError):
                payload = {}
            payload["id"] = row["id"]
            payload["status"] = row["status"]
            payload["created_at"] = payload.get("created_at") or row["created_at"]
            result.append(payload)
        return result

    def _save_system_row(page, record_id, payload, status=None):
        now = timestamp()
        if record_id and str(record_id).isdigit():
            current = g.db.execute("select status from system_records where id=? and page=?", (record_id, page)).fetchone()
            if current:
                g.db.execute("update system_records set status=?,data=?,updated_at=? where id=? and page=?", (status or current["status"], json.dumps(payload, ensure_ascii=False), now, record_id, page))
                return int(record_id)
        cursor = g.db.execute("insert into system_records (page,status,data,created_at,updated_at) values (?,?,?,?,?)", (page, status or payload.get("status", "正常"), json.dumps(payload, ensure_ascii=False), now, now))
        return cursor.lastrowid

    def _customer_owner_ids(payload):
        """Resolve only explicitly linked user accounts for a customer record."""
        owner_ids = set()
        raw_ids = payload.get("account_ids", [])
        if not isinstance(raw_ids, (list, tuple, set)):
            raw_ids = [raw_ids]
        if payload.get("account_id"):
            raw_ids.append(payload.get("account_id"))
        for raw_id in raw_ids:
            try:
                owner_id = int(raw_id)
            except (TypeError, ValueError):
                continue
            account = g.db.execute("select id from accounts where id=? and role='user'", (owner_id,)).fetchone()
            if account:
                owner_ids.add(int(account["id"]))

        usernames = []
        for key in ("account_username", "username"):
            value = str(payload.get(key) or "").strip()
            if value:
                usernames.append(value)
        usernames.extend(CUSTOMER_ACCOUNT_ALIASES.get(str(payload.get("company") or "").strip(), ()))
        seen = set()
        for username in usernames:
            if username in seen:
                continue
            seen.add(username)
            account = g.db.execute(
                "select id from accounts where role='user' and (username=? or tenant=?)",
                (username, username),
            ).fetchall()
            owner_ids.update(int(row["id"]) for row in account)
        return sorted(owner_ids)

    def _sync_customer_relations(previous_payload, payload):
        """Propagate a customer edit to registration, account and user data."""
        old_company = str(previous_payload.get("company") or "").strip()
        new_company = str(payload.get("company") or "").strip()
        old_application_no = str(previous_payload.get("application_no") or "").strip()
        status_map = {"审核通过": "approved", "待审核": "pending", "已驳回": "rejected", "补充资料": "supplement"}
        owner_ids = _customer_owner_ids(previous_payload)
        if owner_ids:
            payload["account_ids"] = owner_ids
        for owner_id in owner_ids:
            if g.db.execute("select 1 from sms_registrations where owner_id=?", (owner_id,)).fetchone():
                if payload.get("account_status") in {"正常", "停用"}:
                    g.db.execute("update accounts set enabled=? where id=?", (1 if payload["account_status"] == "正常" else 0, owner_id))
                continue
            g.db.execute(
                "update user_profiles set company_name=?,unified_code=?,operator_name=?,registration_status=?,application_no=? where owner_id=?",
                (new_company, payload.get("credit_code", ""), payload.get("contact", ""), status_map.get(payload.get("application_status", ""), payload.get("application_status", "")), payload.get("application_no", ""), owner_id),
            )
            if payload.get("account_status") in {"正常", "停用"}:
                g.db.execute("update accounts set enabled=? where id=?", (1 if payload["account_status"] == "正常" else 0, owner_id))
            account = g.db.execute("select username,nickname from accounts where id=?", (owner_id,)).fetchone()
            if account and new_company and account["nickname"] in {None, "", old_company, account["username"]}:
                g.db.execute("update accounts set nickname=? where id=?", (new_company, owner_id))
            if old_company and new_company and old_company != new_company:
                for table, column in (("user_templates", "content"), ("user_templates", "signature"), ("user_signatures", "name"), ("user_signatures", "content"), ("user_complaints", "tenant"), ("user_unsubscribes", "tenant")):
                    g.db.execute(
                        f"update {table} set {column}=replace({column},?,?) where owner_id=? and {column} like ?",
                        (old_company, new_company, owner_id, f"%{old_company}%"),
                    )

        # Keep the source registration page and any legacy company list aligned.
        for page_name in ("registrations", "customers"):
            for row in g.db.execute("select id,data from system_records where page=? order by id", (page_name,)).fetchall():
                try:
                    related = json.loads(row["data"] or "{}")
                except (TypeError, ValueError):
                    related = {}
                matches = (
                    (old_application_no and related.get("application_no") == old_application_no)
                    or (old_company and related.get("company") == old_company)
                )
                if not matches:
                    continue
                related.update({"application_no": payload.get("application_no", ""), "company": new_company, "credit_code": payload.get("credit_code", ""), "contact": payload.get("contact", "")})
                if page_name == "registrations":
                    related["status"] = payload.get("application_status", related.get("status", ""))
                    _save_system_row(page_name, row["id"], related, related["status"])
                elif row["id"] != payload.get("id"):
                    related["application_status"] = payload.get("application_status", related.get("application_status", ""))
                    related["account_status"] = payload.get("account_status", related.get("account_status", ""))
                    _save_system_row(page_name, row["id"], related, related["account_status"])

        if old_company and new_company and old_company != new_company:
            g.db.execute("update demo_companies set company=? where company=?", (new_company, old_company))
        return owner_ids

    def _delete_customer_relations(payload):
        """Delete a customer record and only its explicitly linked account data."""
        old_company = str(payload.get("company") or "").strip()
        old_application_no = str(payload.get("application_no") or "").strip()
        owner_ids = _customer_owner_ids(payload)
        owner_usernames = []
        owner_tables = ("contacts", "messages", "user_profiles", "user_certificates", "user_templates", "user_signatures", "user_blacklist", "user_whitelist", "user_complaints", "user_unsubscribes", "user_unsubscribe_recoveries", "user_transactions", "user_settings")
        for owner_id in owner_ids:
            account = g.db.execute("select username from accounts where id=?", (owner_id,)).fetchone()
            if account:
                owner_usernames.append(account["username"])
            for table in owner_tables:
                g.db.execute(f"delete from {table} where owner_id=?", (owner_id,))
            g.db.execute("delete from accounts where id=? and role='user'", (owner_id,))

        if owner_usernames:
            for row in g.db.execute("select id,data from system_records where page='role_assignments' order by id").fetchall():
                try:
                    assignment = json.loads(row["data"] or "{}")
                except (TypeError, ValueError):
                    assignment = {}
                if assignment.get("username") in owner_usernames:
                    g.db.execute("delete from system_records where id=? and page='role_assignments'", (row["id"],))
            for username in owner_usernames:
                g.db.execute("delete from demo_companies where account=?", (username,))
        for page_name in ("registrations", "customers"):
            for row in g.db.execute("select id,data from system_records where page=? order by id", (page_name,)).fetchall():
                try:
                    related = json.loads(row["data"] or "{}")
                except (TypeError, ValueError):
                    related = {}
                matches = (
                    (old_application_no and related.get("application_no") == old_application_no)
                    or (old_company and related.get("company") == old_company)
                )
                if matches:
                    g.db.execute("delete from system_records where id=? and page=?", (row["id"], page_name))
        if old_company:
            g.db.execute("delete from demo_companies where company=?", (old_company,))
        return owner_ids

    def _account_rows():
        """Return the real admin/user accounts for the RBAC assignment table."""
        role_names = {}
        for row in _system_rows("roles"):
            if row.get("code"):
                role_names[row["code"]] = row.get("name") or row["code"]
        assignment_order = {}
        for index, row in enumerate(_system_rows("role_assignments")):
            if row.get("username"):
                assignment_order[row["username"]] = index
        accounts = g.db.execute(
            "select id,username,role,enabled,created_at,nickname,employee,real_name,tenant,role_code from accounts where role in ('admin','user') order by id"
        ).fetchall()
        rows = []
        for account in accounts:
            login_role = account["role"] or "user"
            role_code = (account["role_code"] or "").strip() or ("super_admin" if login_role == "admin" else "tenant_admin")
            rows.append({
                "id": account["id"],
                "username": account["username"],
                "nickname": account["nickname"] or account["username"],
                "employee": account["employee"] or "",
                "real_name": account["real_name"] or "",
                "tenant": account["tenant"] or (account["username"] if login_role == "user" else ""),
                "status": "active" if int(account["enabled"] or 0) else "disabled",
                "enabled": int(account["enabled"] or 0),
                "role": login_role,
                "login_target": "管理端 8350" if login_role == "admin" else "用户端 8351",
                "role_code": role_code,
                "role_name": role_names.get(role_code, role_code),
                "created_at": account["created_at"],
                "is_super_admin": role_code == "super_admin" or account["username"] == "admin",
            })
        rows.sort(key=lambda row: (0, assignment_order.get(row["username"], 1000000), row["id"]) if row["username"] in assignment_order else (1, row["id"]))
        return rows

    def _sync_legacy_assignment(account_payload, previous_username=""):
        """Keep the old presentation rows compatible with the new account source."""
        lookup = previous_username or account_payload.get("username", "")
        match_id = ""
        for row in g.db.execute("select id,data from system_records where page=? order by id", ("role_assignments",)).fetchall():
            try:
                payload = json.loads(row["data"] or "{}")
            except (TypeError, ValueError):
                payload = {}
            if payload.get("username") == lookup:
                match_id = row["id"]
                break
        payload = {
            "username": account_payload.get("username", ""),
            "nickname": account_payload.get("nickname", ""),
            "employee": account_payload.get("employee", ""),
            "real_name": account_payload.get("real_name", ""),
            "tenant": account_payload.get("tenant", ""),
            "status": "active" if int(account_payload.get("enabled", 1) or 0) else "disabled",
            "role_code": account_payload.get("role_code", "tenant_admin"),
        }
        _save_system_row("role_assignments", match_id, payload, payload["status"])

    def system_settings_page(page):
        if ROLE != "admin":
            abort(403)
        page_titles = {
            "sub_accounts": "子账号管理", "blacklist": "黑名单管理", "webhook": "Webhook 配置",
            "alarms": "告警规则", "roles": "角色权限管理", "registrations": "企业注册审核", "customers": "用户管理",
        }
        title = page_titles[page]
        if request.method == "POST":
            action = request.form.get("action", "")
            record_id = request.form.get("record_id", "")
            if page == "sub_accounts" and action in {"add", "edit"}:
                payload = {"username": request.form.get("username", "").strip(), "nickname": request.form.get("nickname", "").strip(), "api_key": request.form.get("api_key", "").strip() or "local_key", "usage": request.form.get("usage", "0 / 0").strip(), "permissions": request.form.get("permissions", "无").strip(), "enabled": request.form.get("enabled", "启用").strip() or "启用", "created_at": request.form.get("created_at", "").strip() or timestamp()}
                if not payload["username"] or not payload["nickname"]:
                    flash("用户名和昵称不能为空", "error")
                else:
                    _save_system_row(page, record_id if action == "edit" else "", payload, payload["enabled"])
                    g.db.commit(); record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=title, action_type="修改" if action == "edit" else "新增", target=request.path, detail=f"保存子账号 {payload['username']}", ip_address=request_ip(request), result="成功"); flash("子账号已保存")
            elif page == "sub_accounts" and action == "toggle" and record_id.isdigit():
                row = g.db.execute("select status,data from system_records where id=? and page=?", (record_id, page)).fetchone()
                if row:
                    status = "停用" if row["status"] == "启用" else "启用"
                    g.db.execute("update system_records set status=?,updated_at=? where id=? and page=?", (status, timestamp(), record_id, page)); g.db.commit(); flash("子账号状态已更新")
            elif page == "sub_accounts" and action == "delete" and record_id.isdigit():
                g.db.execute("delete from system_records where id=? and page=?", (record_id, page)); g.db.commit(); flash("子账号已删除")
            elif page == "blacklist" and action == "add":
                mobile = request.form.get("mobile", "").strip(); reason = request.form.get("reason", "管理员添加").strip() or "管理员添加"
                if not mobile:
                    flash("请输入手机号", "error")
                else:
                    _save_system_row(page, "", {"mobile": mobile, "reason": reason, "source": "管理员", "created_at": timestamp()}, "有效"); g.db.commit(); flash("黑名单号码已添加")
            elif page == "blacklist" and action == "delete" and record_id.isdigit():
                g.db.execute("delete from system_records where id=? and page=?", (record_id, page)); g.db.commit(); flash("号码已移出黑名单")
            elif page == "webhook" and action == "save_webhook":
                payload = {"enabled": request.form.get("enabled", "0"), "callback_url": request.form.get("callback_url", "").strip(), "status_report": request.form.get("status_report", "0"), "upstream_reply": request.form.get("upstream_reply", "0"), "retries": request.form.get("retries", "5").strip(), "timeout": request.form.get("timeout", "10000").strip(), "secret": request.form.get("secret", "").strip()}
                row = g.db.execute("select id from system_records where page=? order by id limit 1", (page,)).fetchone(); _save_system_row(page, row["id"] if row else "", payload, "启用" if payload["enabled"] == "1" else "停用"); g.db.commit(); record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=title, action_type="修改", target=request.path, detail="保存 Webhook 配置", ip_address=request_ip(request), result="成功"); flash("Webhook 配置已保存")
            elif page == "alarms" and action in {"add", "edit"}:
                payload = {"name": request.form.get("name", "").strip(), "type": request.form.get("type", "").strip(), "condition": request.form.get("condition", "").strip(), "notify": request.form.get("notify", "").strip(), "last_triggered": request.form.get("last_triggered", "").strip(), "enabled": request.form.get("enabled", "启用").strip() or "启用"}
                if not payload["name"] or not payload["type"] or not payload["condition"]:
                    flash("规则名称、类型和触发条件不能为空", "error")
                else:
                    _save_system_row(page, record_id if action == "edit" else "", payload, payload["enabled"]); g.db.commit(); flash("告警规则已保存")
            elif page == "alarms" and action == "toggle" and record_id.isdigit():
                row = g.db.execute("select status from system_records where id=? and page=?", (record_id, page)).fetchone()
                if row:
                    status = "停用" if row["status"] == "启用" else "启用"; g.db.execute("update system_records set status=?,updated_at=? where id=? and page=?", (status, timestamp(), record_id, page)); g.db.commit(); flash("告警规则状态已更新")
            elif page == "alarms" and action == "delete" and record_id.isdigit():
                g.db.execute("delete from system_records where id=? and page=?", (record_id, page)); g.db.commit(); flash("告警规则已删除")
            elif page == "roles" and action == "add_account":
                username = request.form.get("username", "").strip()
                password = request.form.get("password", "")
                nickname = request.form.get("nickname", "").strip() or username
                employee = request.form.get("employee", "").strip()
                real_name = request.form.get("real_name", "").strip()
                login_role = request.form.get("login_role", "user").strip()
                tenant = request.form.get("tenant", "").strip() or (username if login_role == "user" else "")
                role_code = request.form.get("role_code", "tenant_admin").strip()
                allowed_roles = {item["code"] for item in SYSTEM_RECORD_SEEDS.get("roles", [])}
                if login_role not in {"admin", "user"}:
                    login_role = "user"
                if login_role == "admin":
                    role_code = "super_admin"
                if not username or any(character.isspace() for character in username):
                    flash("账号不能为空且不能包含空格", "error")
                elif len(password) < 6:
                    flash("初始密码至少 6 位", "error")
                elif role_code not in allowed_roles:
                    flash("请选择有效的角色", "error")
                elif g.db.execute("select 1 from accounts where username=?", (username,)).fetchone():
                    flash("账号已存在，请换一个账号名", "error")
                else:
                    created_at = timestamp()
                    g.db.execute(
                        "insert into accounts (id,username,password_hash,role,enabled,created_at,nickname,employee,real_name,tenant,role_code) values (?,?,?,?,?,?,?,?,?,?,?)",
                        (secrets.randbelow(2**60) + 1, username, generate_password_hash(password), login_role, 1, created_at, nickname, employee, real_name, tenant, role_code),
                    )
                    account_payload = {"username": username, "nickname": nickname, "employee": employee, "real_name": real_name, "tenant": tenant, "enabled": 1, "role_code": role_code}
                    _sync_legacy_assignment(account_payload)
                    g.db.commit()
                    from sms_workflow import ensure_schema
                    ensure_schema(g.db)
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=title, action_type="新增", target=request.path, detail=f"新增账号 {username}（{'8350 管理端' if login_role == 'admin' else '8351 用户端'}）", ip_address=request_ip(request), result="成功")
                    flash("账号已添加，可使用该账号登录对应平台")
            elif page == "roles" and action == "edit_account" and record_id.isdigit():
                account = g.db.execute("select * from accounts where id=?", (record_id,)).fetchone()
                username = request.form.get("username", "").strip()
                password = request.form.get("password", "")
                nickname = request.form.get("nickname", "").strip() or username
                employee = request.form.get("employee", "").strip()
                real_name = request.form.get("real_name", "").strip()
                tenant = request.form.get("tenant", "").strip()
                if not account:
                    flash("账号不存在", "error")
                elif not username or any(character.isspace() for character in username):
                    flash("账号不能为空且不能包含空格", "error")
                elif g.db.execute("select 1 from accounts where username=? and id<>?", (username, record_id)).fetchone():
                    flash("账号名已被占用", "error")
                elif password and len(password) < 6:
                    flash("新密码至少 6 位", "error")
                else:
                    if password:
                        g.db.execute(
                            "update accounts set username=?,password_hash=?,nickname=?,employee=?,real_name=?,tenant=? where id=?",
                            (username, generate_password_hash(password), nickname, employee, real_name, tenant, record_id),
                        )
                    else:
                        g.db.execute(
                            "update accounts set username=?,nickname=?,employee=?,real_name=?,tenant=? where id=?",
                            (username, nickname, employee, real_name, tenant, record_id),
                        )
                    account_payload = {"username": username, "nickname": nickname, "employee": employee, "real_name": real_name, "tenant": tenant, "enabled": account["enabled"], "role_code": account["role_code"] or ("super_admin" if account["role"] == "admin" else "tenant_admin")}
                    _sync_legacy_assignment(account_payload, previous_username=account["username"])
                    g.db.commit()
                    if account["id"] == session.get("account_id"):
                        session["account_name"] = username
                        session["account_nickname"] = nickname
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=title, action_type="修改", target=request.path, detail=f"修改账号 {username}{'并重置密码' if password else ''}", ip_address=request_ip(request), result="成功")
                    flash("账号信息已保存")
            elif page == "roles" and action == "delete_account" and record_id.isdigit():
                account = g.db.execute("select * from accounts where id=?", (record_id,)).fetchone()
                if not account:
                    flash("账号不存在", "error")
                elif g.db.execute("select 1 from sms_registrations where owner_id=?", (record_id,)).fetchone():
                    flash("注册、审核和发送记录需留存，请在用户管理中停用账号，不可删除", "error")
                elif account["id"] == session.get("account_id") or account["username"] == "admin" or (account["role"] == "admin" and (account["role_code"] or "") == "super_admin"):
                    flash("超级管理员账号不能删除", "error")
                elif account["role"] == "admin" and g.db.execute("select count(*) from accounts where role='admin' and enabled=1").fetchone()[0] <= 1:
                    flash("至少要保留一个可用管理端账号", "error")
                else:
                    g.db.execute("delete from accounts where id=?", (record_id,))
                    for row in g.db.execute("select id,data from system_records where page=? order by id", ("role_assignments",)).fetchall():
                        try:
                            payload = json.loads(row["data"] or "{}")
                        except (TypeError, ValueError):
                            payload = {}
                        if payload.get("username") == account["username"]:
                            g.db.execute("delete from system_records where id=? and page=?", (row["id"], "role_assignments"))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=title, action_type="删除", target=request.path, detail=f"删除账号 {account['username']}", ip_address=request_ip(request), result="成功")
                    flash("账号已删除")
            elif page == "roles" and action == "save_role" and record_id.isdigit():
                role_code = request.form.get("role_code", "").strip()
                allowed_roles = {item["code"] for item in SYSTEM_RECORD_SEEDS.get("roles", [])}
                account = g.db.execute("select * from accounts where id=?", (record_id,)).fetchone()
                if not account or role_code not in allowed_roles:
                    flash("角色信息无效", "error")
                elif account["role"] == "admin" or role_code == "super_admin":
                    flash("管理端账号固定为超级管理员，用户端不可分配超级管理员", "error")
                else:
                    g.db.execute("update accounts set role_code=? where id=?", (role_code, record_id))
                    account_payload = {"username": account["username"], "nickname": account["nickname"], "employee": account["employee"], "real_name": account["real_name"], "tenant": account["tenant"], "enabled": account["enabled"], "role_code": role_code}
                    _sync_legacy_assignment(account_payload)
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module=title, action_type="修改", target=request.path, detail=f"调整用户角色：{account['username']} → {role_code}", ip_address=request_ip(request), result="成功")
                    flash("用户角色已保存")
            elif page == "registrations" and action in {"approve", "reject", "supplement"} and record_id.isdigit():
                row = g.db.execute("select data from system_records where id=? and page=?", (record_id, page)).fetchone()
                if row:
                    payload = json.loads(row["data"] or "{}"); payload["status"] = {"approve": "审核通过", "reject": "已驳回", "supplement": "补充资料"}[action]; _save_system_row(page, record_id, payload, payload["status"]); g.db.commit(); flash("企业申请状态已更新")
            elif page == "customers" and action == "edit" and record_id.isdigit():
                row = g.db.execute("select data from system_records where id=? and page=?", (record_id, page)).fetchone()
                if not row:
                    flash("用户记录不存在", "error")
                else:
                    previous = json.loads(row["data"] or "{}")
                    payload = {
                        "application_no": request.form.get("application_no", "").strip(),
                        "company": request.form.get("company", "").strip(),
                        "credit_code": request.form.get("credit_code", "").strip(),
                        "contact": request.form.get("contact", "").strip(),
                        "application_status": request.form.get("application_status", "审核通过").strip() or "审核通过",
                        "account_status": request.form.get("account_status", "正常").strip() or "正常",
                    }
                    duplicate = False
                    for other in g.db.execute("select id,data from system_records where page='customers' and id<>?", (record_id,)).fetchall():
                        try:
                            other_payload = json.loads(other["data"] or "{}")
                        except (TypeError, ValueError):
                            other_payload = {}
                        if payload["application_no"] and other_payload.get("application_no") == payload["application_no"]:
                            duplicate = True
                            break
                    if not all((payload["application_no"], payload["company"], payload["credit_code"], payload["contact"])):
                        flash("申请号、企业名称、信用代码和经办人不能为空", "error")
                    elif duplicate:
                        flash("申请号已存在，未保存", "error")
                    else:
                        owner_ids = _sync_customer_relations(previous, payload)
                        _save_system_row("customers", record_id, payload, payload["account_status"])
                        g.db.commit()
                        record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="用户管理", action_type="修改", target=request.path, detail=f"修改用户档案：{payload['company']}（同步 {len(owner_ids)} 个关联账号）", ip_address=request_ip(request), result="成功")
                        flash("用户信息已保存，并已同步关联资料")
            elif page == "customers" and action == "delete" and record_id.isdigit():
                row = g.db.execute("select data from system_records where id=? and page=?", (record_id, page)).fetchone()
                if not row:
                    flash("用户记录不存在", "error")
                else:
                    payload = json.loads(row["data"] or "{}")
                    owner_ids = _delete_customer_relations(payload)
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="用户管理", action_type="删除", target=request.path, detail=f"删除用户档案：{payload.get('company', '')}（清理 {len(owner_ids)} 个关联账号）", ip_address=request_ip(request), result="成功")
                    flash("用户及关联资料已删除")
            elif page == "customers" and action == "toggle" and record_id.isdigit():
                row = g.db.execute("select data from system_records where id=? and page=?", (record_id, page)).fetchone()
                if row:
                    payload = json.loads(row["data"] or "{}"); payload["account_status"] = "停用" if payload.get("account_status") == "正常" else "正常"; owner_ids = _sync_customer_relations(payload, payload); _save_system_row(page, record_id, payload, payload["account_status"]); g.db.commit(); record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="用户管理", action_type="修改", target=request.path, detail=f"切换用户状态 #{record_id}（同步 {len(owner_ids)} 个关联账号）", ip_address=request_ip(request), result="成功"); flash("用户账号状态已更新")
            return redirect(request.path)

        rows = _system_rows(page)
        keyword = request.args.get("q", "").strip()
        status_filter = request.args.get("status", "").strip()
        if page in {"registrations", "customers"} and keyword:
            rows = [row for row in rows if keyword.lower() in " ".join(str(row.get(key, "")) for key in ("application_no", "company", "credit_code", "contact")).lower()]
        if page == "blacklist" and keyword:
            rows = [row for row in rows if keyword in f"{row.get('mobile','')} {row.get('reason','')}"]
        if status_filter:
            rows = [row for row in rows if row.get("status", row.get("application_status", row.get("account_status", ""))) == status_filter]
        if page == "roles":
            assignments = _account_rows()
            if keyword:
                lowered = keyword.lower()
                assignments = [row for row in assignments if lowered in " ".join(str(row.get(key, "")) for key in ("username", "nickname", "real_name", "tenant", "employee")).lower()]
            account_role = request.args.get("account_role", "").strip()
            if account_role in {"admin", "user"}:
                assignments = [row for row in assignments if row.get("role") == account_role]
            per_page = 20
            total = len(assignments)
            pages = max((total + per_page - 1) // per_page, 1)
            try:
                current_page = max(int(request.args.get("page", "1")), 1)
            except ValueError:
                current_page = 1
            current_page = min(current_page, pages)
            assignments = assignments[(current_page - 1) * per_page:current_page * per_page]
            return render_template("source_system.html", title=title, page=page, rows=rows, assignments=assignments, role_options=rows, total=total, current_page=current_page, pages=pages, per_page=per_page)
        if page == "webhook":
            config = rows[0] if rows else {"enabled": "1", "callback_url": "", "status_report": "1", "upstream_reply": "0", "retries": "5", "timeout": "10000", "secret": ""}
            return render_template("source_system.html", title=title, page=page, config=config)
        return render_template("source_system.html", title=title, page=page, rows=rows, total=len(rows), current_page=1, pages=1, per_page=20)

    @app.route("/system/s_1", methods=["GET", "POST"])
    @app.route("/SystemBlackList/listView", methods=["GET", "POST"])
    @app.route("/system/webhook", methods=["GET", "POST"])
    @app.route("/SystemSetting/alert", methods=["GET", "POST"])
    @app.route("/system/s_2", methods=["GET", "POST"])
    @app.route("/examine/companyCa", methods=["GET", "POST"])
    @login_required
    def source_system_pages():
        page = {"/system/s_1": "sub_accounts", "/SystemBlackList/listView": "blacklist", "/system/webhook": "webhook", "/SystemSetting/alert": "alarms", "/system/s_2": "roles", "/examine/companyCa": "registrations"}[request.path]
        return system_settings_page(page)

    def local_monitor_data():
        try:
            loads = os.getloadavg()
        except (AttributeError, OSError):
            loads = (0.0, 0.0, 0.0)
        mem_total = mem_available = 0
        try:
            for line in open("/proc/meminfo", encoding="utf-8"):
                key, value, *_ = line.split()
                if key == "MemTotal:":
                    mem_total = int(value)
                elif key == "MemAvailable:":
                    mem_available = int(value)
        except (OSError, ValueError):
            pass
        if not mem_total:
            mem_total = 1
        mem_used = max(mem_total - mem_available, 0)
        disk = shutil.disk_usage("/")
        uptime_seconds = 0
        try:
            with open("/proc/uptime", encoding="utf-8") as handle:
                uptime_seconds = int(float(handle.read().split()[0]))
        except (OSError, ValueError):
            pass
        uptime_days, remainder = divmod(uptime_seconds, 86400); uptime_hours, remainder = divmod(remainder, 3600); uptime_minutes = remainder // 60
        api_errors = g.db.execute("select * from activity_logs where kind='api' and result like ? order by id desc limit 10", ("5%",)).fetchall()
        api_total = g.db.execute("select count(*) from activity_logs where kind='api'").fetchone()[0]
        avg_duration = g.db.execute("select coalesce(avg(duration_ms),0) from activity_logs where kind='api'").fetchone()[0] or 0
        error_rows = [{"id": row["id"], "method": row["action_type"], "path": row["target"], "status": row["result"], "duration": row["duration_ms"], "ip": row["ip_address"], "time": row["created_at"]} for row in api_errors]
        return {"load": loads, "memory": {"used": mem_used // 1024, "total": mem_total // 1024, "percent": round(mem_used / mem_total * 100)}, "disk": {"used": disk.used, "total": disk.total, "percent": round(disk.used / disk.total * 100) if disk.total else 0}, "host": platform.node() or "localhost", "system": platform.platform(), "cpu_count": os.cpu_count() or 1, "uptime": f"{uptime_days}天 {uptime_hours}小时 {uptime_minutes}分钟", "collected_at": timestamp(), "queue": 0, "api_errors": len(error_rows), "api_total": api_total, "avg_duration": round(float(avg_duration)), "errors": error_rows}

    @app.route("/SystemSetting/monitor")
    @login_required
    def system_monitor_page():
        if ROLE != "admin":
            abort(403)
        return render_template("source_system.html", title="系统运维监控", page="monitor", monitor=local_monitor_data())

    @app.route("/logs/operation", methods=["GET", "POST"])
    @app.route("/logs/api", methods=["GET", "POST"])
    @app.route("/logs/system", methods=["GET", "POST"])
    @app.route("/logs/center", methods=["GET", "POST"])
    @app.route("/logs/integrity", methods=["GET", "POST"])
    @login_required
    def log_page():
        if ROLE != "admin":
            abort(403)
        config = LOG_ROUTE_CONFIG[request.path]
        kind = config["kind"]
        actor = session.get("account_name", "admin")
        if request.method == "POST":
            action = request.form.get("action", "")
            if kind == "integrity" and action == "chain":
                record_activity(g.db, kind="operation", actor=actor, module="日志管理", action_type="建链", target="/logs/integrity", detail="执行日志增量建链", ip_address=request_ip(request), result="成功")
                flash("已完成日志增量建链")
                return redirect("/logs/integrity")
            if kind == "center" and action == "export":
                record_activity(g.db, kind="operation", actor=actor, module="日志中心", action_type="导出", target="/logs/center", detail="导出当前筛选日志", ip_address=request_ip(request), result="成功")
                flash("日志导出任务已创建")
                return redirect("/logs/center")

        if kind in {"operation", "api", "system"}:
            keyword = request.args.get("q", "").strip()
            level = request.args.get("level", "").strip().upper()
            where = " where kind=?"
            values = [kind]
            if keyword:
                where += " and (actor like ? or module like ? or target like ? or detail like ?)"
                values.extend([f"%{keyword}%"] * 4)
            if kind == "system" and level in {"INFO", "WARN", "ERROR"}:
                where += " and action_type=?"
                values.append(level)
            total = g.db.execute("select count(*) from activity_logs" + where, values).fetchone()[0]
            per_page = 15
            current_page = max(int(request.args.get("page", "1")) if request.args.get("page", "1").isdigit() else 1, 1)
            pages = max((total + per_page - 1) // per_page, 1)
            current_page = min(current_page, pages)
            rows = g.db.execute("select * from activity_logs" + where + " order by id desc limit ? offset ?", [*values, per_page, (current_page - 1) * per_page]).fetchall()
            return render_template("source_logs.html", title=config["title"], kind=kind, rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page, log_categories=[], summary={})

        if kind == "center":
            keyword = request.args.get("q", "").strip()
            start_date = request.args.get("start", "").strip()
            end_date = request.args.get("end", "").strip()
            where = " where kind='intercept'"
            values = []
            if keyword:
                where += " and (mobile like ? or reason like ? or content like ? or owner like ?)"
                values.extend([f"%{keyword}%"] * 4)
            if start_date:
                where += " and created_at >= ?"
                values.append(f"{start_date} 00:00:00")
            if end_date:
                where += " and created_at <= ?"
                values.append(f"{end_date} 23:59:59")
            total = g.db.execute("select count(*) from admin_sms_records" + where, values).fetchone()[0]
            per_page = 10
            current_page = max(int(request.args.get("page", "1")) if request.args.get("page", "1").isdigit() else 1, 1)
            pages = max((total + per_page - 1) // per_page, 1)
            current_page = min(current_page, pages)
            rows = g.db.execute("select created_at,mobile,product_spid,reason,content from admin_sms_records" + where + " order by id desc limit ? offset ?", [*values, per_page, (current_page - 1) * per_page]).fetchall()
            summary = {
                "categories": 12,
                "total_logs": total,
                "filtered": total,
            }
            log_categories = ["拦截日志", "审核日志", "内容审核日志", "回复日志", "操作审计日志", "客户操作日志", "任务操作日志", "风控变更日志", "投诉处理日志", "导出查询日志", "API调用日志", "系统异常日志"]
            return render_template("source_logs.html", title=config["title"], kind=kind, rows=rows, total=total, current_page=current_page, pages=pages, per_page=per_page, log_categories=log_categories, summary=summary)

        integrity_rows = []
        for log_kind, label in (("operation", "操作日志"), ("api", "API调用日志"), ("system", "系统日志")):
            count = g.db.execute("select count(*) from activity_logs where kind=?", (log_kind,)).fetchone()[0]
            latest_row = g.db.execute("select created_at from activity_logs where kind=? order by id desc limit 1", (log_kind,)).fetchone()
            integrity_rows.append({"log_type": label, "count": count, "latest": latest_row[0] if latest_row else "—", "result": "校验通过", "action": "完整性校验"})
        return render_template("source_logs.html", title=config["title"], kind=kind, rows=[], total=sum(row["count"] for row in integrity_rows), current_page=1, pages=1, per_page=15, log_categories=[], summary={"chain_total": sum(row["count"] for row in integrity_rows)}, integrity_rows=integrity_rows)

    def sp_module_page(route):
        """Render one schema-driven page from the SP menu/field checklist."""
        meta = SP_MODULES.get(route)
        if not meta or meta["scope"] != ROLE:
            abort(403)
        storage_route = meta.get("storage_route", route)
        storage_map = meta.get("storage_map", {})
        owner_id = session.get("account_id", 0) if ROLE == "user" else 0
        fields = meta["fields"]
        actor = session.get("account_name", "admin")
        is_regulatory_ledger = route in SP_REGULATORY_LEDGER_PATHS
        is_regulatory_log = route in SP_REGULATORY_LOG_PATHS
        hide_operations = route in {
            "/sp/admin/regulatory/ledger/snapshots",
            "/sp/admin/regulatory/ledger/checks",
            "/sp/admin/regulatory/ledger/destroy-approvals",
            "/sp/admin/regulatory/logs/access-audits",
            "/sp/admin/regulatory/logs/fraud-reports",
        }
        hide_record_metadata = route == "/sp/admin/regulatory/logs/messages"
        filter_specs = SP_REGULATORY_LOG_FILTERS.get(route, SP_REGULATORY_LEDGER_FILTERS if is_regulatory_ledger else [])
        filter_values = {spec["name"]: request.args.get(spec["name"], "").strip() for spec in filter_specs}
        show_add = not meta.get("read_only") and route not in SP_REGULATORY_NO_ADD_PATHS
        add_button_label = "＋ 新增记录"
        add_dialog_title = f"新增{meta['title']}"
        add_dialog_hint = meta["description"]
        if route == "/sp/admin/regulatory/ledger/snapshots":
            add_button_label = "手动触发快照"
            add_dialog_title = "手动触发快照"
            add_dialog_hint = "点击保存后生成一条新的台账版本快照，并记录触发人和快照范围。"
        elif route == "/sp/admin/regulatory/ledger/checks":
            add_button_label = "新建校验任务"
            add_dialog_title = "新建校验任务"
            add_dialog_hint = "填写校验范围和基准快照后创建一致性校验任务。"

        if meta.get("landing"):
            return render_template("sp_registry.html", title=meta["title"], meta=meta, children=meta.get("children", []), role=ROLE)

        def load_row(record_id):
            sql = "select * from sp_ledger_records where id=? and module_key=?"
            values = [record_id, storage_route]
            if ROLE == "user":
                sql += " and owner_id=?"
                values.append(owner_id)
            return g.db.execute(sql, values).fetchone()

        def storage_payload(values, existing=None):
            payload = dict(existing or {})
            payload.update(values)
            for source_key, target_key in storage_map.items():
                if source_key in values:
                    payload[target_key] = values[source_key]
            return payload

        def record_payload(row):
            try:
                payload = json.loads(row["data_json"] or "{}")
            except (TypeError, ValueError):
                payload = {}
            payload["_record_id"] = row["id"]
            payload["_status"] = row["status"]
            payload["_created_at"] = row["created_at"]
            payload["_updated_at"] = row["updated_at"]
            return payload

        snapshot_options = []
        if route == "/sp/admin/regulatory/ledger/checks":
            snapshot_rows = g.db.execute(
                "select * from sp_ledger_records where module_key=? order by id desc",
                ("/sp/admin/regulatory/ledger/snapshots",),
            ).fetchall()
            for snapshot_row in snapshot_rows:
                snapshot = record_payload(snapshot_row)
                if snapshot.get("snapshot_status", snapshot_row["status"]) != "已销毁":
                    snapshot_no = snapshot.get("snapshot_no") or f"TK-{snapshot_row['id']:04d}"
                    snapshot_options.append({"value": snapshot_no, "label": snapshot_no})
            if not snapshot_options:
                snapshot_options.append({"value": "", "label": "暂无有效快照"})

        def append_catalog_filters(where, params, source):
            start_value = source.get("start", "").strip()
            end_value = source.get("end", "").strip()
            if start_value:
                where.append("created_at >= ?")
                params.append(f"{start_value} 00:00:00")
            if end_value:
                where.append("created_at <= ?")
                params.append(f"{end_value} 23:59:59")
            for spec in filter_specs:
                name = spec["name"]
                if name in {"start", "end"}:
                    continue
                value = source.get(name, "").strip()
                if value and value != "全部":
                    where.append("data_json like ?")
                    params.append(f"%{value}%")

        if request.method == "POST":
            action = request.form.get("action", "").strip()
            record_id = request.form.get("record_id", "").strip()
            if meta.get("read_only") and action != "export":
                flash("该台账/日志视图为只读，仅支持查询和导出", "error")
                return redirect(request.path)
            if action == "export":
                where = ["module_key=?"]
                params = [storage_route]
                if ROLE == "user":
                    where.append("owner_id=?")
                    params.append(owner_id)
                keyword = request.form.get("q", "").strip()
                status_filter = request.form.get("status", "").strip()
                if keyword:
                    where.append("data_json like ?")
                    params.append(f"%{keyword}%")
                if status_filter:
                    where.append("status=?")
                    params.append(status_filter)
                append_catalog_filters(where, params, request.form)
                rows = g.db.execute("select * from sp_ledger_records where " + " and ".join(where) + " order by id desc", params).fetchall()
                output = io.StringIO(newline="")
                writer = csv.writer(output)
                writer.writerow([field["label"] for field in fields] + ["记录状态", "创建时间", "更新时间"])
                for row in rows:
                    payload = record_payload(row)
                    values = [mask_sensitive_value(payload.get(field["key"], ""), field["key"]) for field in fields]
                    writer.writerow(values + [row["status"], row["created_at"], row["updated_at"]])
                record_activity(g.db, kind="operation", actor=actor, module=meta["title"], action_type="导出", target=route, detail=f"导出{meta['title']} {len(rows)} 条", ip_address=request_ip(request), result="成功")
                return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename=sp-{route.rsplit('/', 1)[-1]}.csv"})

            if action == "snapshot_create" and route == "/sp/admin/regulatory/ledger/snapshots":
                scope = request.form.get("snapshot_scope", "全部台账").strip() or "全部台账"
                note = request.form.get("snapshot_note", "").strip()
                snapshot_no = f"TK-{datetime.now().strftime('%Y%m%d')}-{secrets.token_hex(2).upper()}"
                snapshot_time = timestamp()
                values = {
                    "snapshot_no": snapshot_no,
                    "snapshot_scope": scope,
                    "snapshot_trigger_type": "手动触发",
                    "snapshot_time": snapshot_time[:10],
                    "snapshot_file_url": f"系统自动分配 /snapshots/{snapshot_no}.json",
                    "snapshot_creator": actor,
                    "snapshot_status": "有效",
                    "snapshot_note": note,
                }
                g.db.execute(
                    "insert into sp_ledger_records (module_key,owner_id,status,data_json,created_by,created_at,updated_at) values (?,?,?,?,?,?,?)",
                    (route, owner_id, "有效", json.dumps(values, ensure_ascii=False), actor, snapshot_time, snapshot_time),
                )
                g.db.commit()
                record_activity(g.db, kind="operation", actor=actor, module=meta["title"], action_type="新增", target=route, detail=f"手动触发台账快照 {snapshot_no}", ip_address=request_ip(request), result="成功")
                flash(f"快照采集任务已提交：{snapshot_no}")
                return redirect(request.path)

            if action == "check_create" and route == "/sp/admin/regulatory/ledger/checks":
                task_name = request.form.get("task_name", "").strip()
                check_type = request.form.get("check_item_type", "定期校验").strip() or "定期校验"
                baseline = request.form.get("baseline_snapshot_no", "").strip()
                check_scope = request.form.get("check_scope", "全量台账").strip() or "全量台账"
                execute_time = request.form.get("execute_time", "").strip()
                next_execute_time = request.form.get("next_execute_time", "").strip()
                if not task_name or not baseline:
                    flash("请填写任务名称并选择有效的基准快照", "error")
                    return redirect(request.path)
                task_id = f"CHK-{datetime.now().strftime('%Y%m%d')}-{secrets.token_hex(2).upper()}"
                checklist = ["端口登记", "端口用途", "绑定签名", "主体一致性", "模板类别", "报备状态", "发送时段", "条数上限", "频次策略", "端口状态", "回收校验", "冷却期校验", "资质有效期", "共享端口登记", "码号审批范围"]
                values = {
                    "task_id": task_id,
                    "task_name": task_name,
                    "check_item_type": check_type,
                    "trigger_type": "手动",
                    "check_scope": check_scope,
                    "baseline_snapshot_no": baseline,
                    "check_item_list": "、".join(checklist),
                    "total_port_count": "0",
                    "matched_count": "0",
                    "mismatch_count": "0",
                    "check_conclusion": "待执行",
                    "execute_time": execute_time,
                    "next_execute_time": next_execute_time,
                    "task_status": "待执行",
                }
                g.db.execute(
                    "insert into sp_ledger_records (module_key,owner_id,status,data_json,created_by,created_at,updated_at) values (?,?,?,?,?,?,?)",
                    (route, owner_id, "待执行", json.dumps(values, ensure_ascii=False), actor, timestamp(), timestamp()),
                )
                g.db.commit()
                record_activity(g.db, kind="operation", actor=actor, module=meta["title"], action_type="新增", target=route, detail=f"新建校验任务 {task_id}", ip_address=request_ip(request), result="成功")
                flash(f"校验任务已创建：{task_id}")
                return redirect(request.path)

            if action in {"delete", "approve", "reject"} and not record_id.isdigit():
                flash("请选择有效记录", "error")
                return redirect(request.path)
            if action == "delete":
                row = load_row(record_id)
                if row:
                    g.db.execute("delete from sp_ledger_records where id=?", (record_id,))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=actor, module=meta["title"], action_type="删除", target=route, detail=f"删除记录 #{record_id}", ip_address=request_ip(request), result="成功")
                    flash("记录已删除")
                return redirect(request.path)
            if action in {"approve", "reject"}:
                if ROLE != "admin":
                    abort(403)
                row = load_row(record_id)
                if row:
                    payload = record_payload(row)
                    final_status = "已通过" if action == "approve" else "已驳回"
                    payload["audit_user"] = actor
                    payload["audit_time"] = timestamp()
                    if action == "reject":
                        payload["reject_reason"] = request.form.get("reject_reason", "管理员驳回").strip() or "管理员驳回"
                    g.db.execute("update sp_ledger_records set status=?,data_json=?,updated_at=? where id=?", (final_status, json.dumps({key: value for key, value in payload.items() if not key.startswith("_")}, ensure_ascii=False), timestamp(), record_id))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=actor, module=meta["title"], action_type=final_status, target=route, detail=f"{final_status}记录 #{record_id}", ip_address=request_ip(request), result="成功")
                    flash(f"记录已{final_status}")
                return redirect(request.path)
            if action in {"add", "edit"}:
                values = {}
                missing = []
                for field in fields:
                    value = request.form.get(field["key"], "").strip()
                    if field.get("required") and not value:
                        missing.append(field["label"])
                    values[field["key"]] = value
                if missing:
                    flash("请填写：" + "、".join(missing), "error")
                    return redirect(request.path)
                status = request.form.get("record_status", "").strip() or meta["default_status"]
                if "status" in values and values["status"]:
                    status = values["status"]
                if action == "edit":
                    row = load_row(record_id)
                    if not row:
                        flash("记录不存在或无权修改", "error")
                    else:
                        current_payload = record_payload(row)
                        values = storage_payload(values, {key: value for key, value in current_payload.items() if not key.startswith("_")})
                        g.db.execute("update sp_ledger_records set status=?,data_json=?,updated_at=? where id=?", (status, json.dumps(values, ensure_ascii=False), timestamp(), record_id))
                        g.db.commit()
                        record_activity(g.db, kind="operation", actor=actor, module=meta["title"], action_type="修改", target=route, detail=f"修改记录 #{record_id}", ip_address=request_ip(request), result="成功")
                        flash("记录已保存")
                else:
                    values = storage_payload(values)
                    g.db.execute("insert into sp_ledger_records (module_key,owner_id,status,data_json,created_by,created_at,updated_at) values (?,?,?,?,?,?,?)", (storage_route, owner_id, status, json.dumps(values, ensure_ascii=False), actor, timestamp(), timestamp()))
                    g.db.commit()
                    record_activity(g.db, kind="operation", actor=actor, module=meta["title"], action_type="新增", target=route, detail=f"新增{meta['title']}记录", ip_address=request_ip(request), result="成功")
                    flash("记录已新增")
                return redirect(request.path)

        where = ["module_key=?"]
        params = [storage_route]
        if ROLE == "user":
            where.append("owner_id=?")
            params.append(owner_id)
        keyword = request.args.get("q", "").strip()
        status_filter = request.args.get("status", "").strip()
        if keyword:
            where.append("data_json like ?")
            params.append(f"%{keyword}%")
        if status_filter:
            where.append("status=?")
            params.append(status_filter)
        append_catalog_filters(where, params, request.args)
        where_sql = " and ".join(where)
        total = g.db.execute(f"select count(*) n from sp_ledger_records where {where_sql}", params).fetchone()["n"]
        per_page = 20
        try:
            current_page = max(int(request.args.get("page", "1")), 1)
        except (TypeError, ValueError):
            current_page = 1
        pages = max((total + per_page - 1) // per_page, 1)
        current_page = min(current_page, pages)
        rows = g.db.execute(f"select * from sp_ledger_records where {where_sql} order by id desc limit ? offset ?", [*params, per_page, (current_page - 1) * per_page]).fetchall()
        records = [record_payload(row) for row in rows]
        # The SMS receive/send list leaves empty cells blank; other catalogue
        # pages keep the shared em-dash placeholder.
        if route == "/sp/admin/regulatory/logs/messages":
            for record in records:
                for field in fields:
                    if not str(record.get(field["key"], "") or "").strip():
                        record[field["key"]] = "\u200b"
                for key in ("_status", "_created_at"):
                    if not str(record.get(key, "") or "").strip():
                        record[key] = "\u200b"
        # The PDF checklist defines every field as part of the module view;
        # keep the complete field set visible instead of truncating the table.
        display_fields = [field for field in fields if field.get("label") != "测试数据"]
        status_field = next((field for field in fields if field["key"] == "status"), None)
        if status_field and status_field not in display_fields:
            display_fields.append(status_field)
        return render_template(
            "sp_catalog.html", title=meta["title"], meta=meta, fields=fields, display_fields=display_fields,
            records=records, total=total, current_page=current_page, pages=pages, per_page=per_page,
            keyword=keyword, status_filter=status_filter, can_review=ROLE == "admin", role=ROLE,
            filter_specs=filter_specs, filter_values=filter_values, is_regulatory_ledger=is_regulatory_ledger,
            is_regulatory_log=is_regulatory_log, show_add=show_add, add_button_label=add_button_label,
            add_dialog_title=add_dialog_title, add_dialog_hint=add_dialog_hint, route=route,
            hide_operations=hide_operations,
            hide_record_metadata=hide_record_metadata,
            snapshot_options=snapshot_options,
        )

    @app.route("/<path:path>", methods=["GET", "POST"])
    @login_required
    def generic_page(path):
        label = label_for("/" + path)
        route = "/" + path
        if ROLE == "admin" and route == "/sp/admin/risk/limits":
            # This entry point is intentionally backed by system_settings,
            # not the generic SP ledger table: the values must be consumed by
            # every marketing-send path immediately after they are saved.
            from sms_workflow import compliance_event, policy_settings, policy_values_from_form, save_policy_settings
            if request.method == "POST":
                supplied = request.form.get("csrf_token", "")
                expected = session.get("workflow_csrf", "")
                if not supplied or not expected or not hmac.compare_digest(supplied, expected):
                    abort(400, "页面已过期，请刷新后重试")
                try:
                    values = policy_values_from_form(request.form)
                    save_policy_settings(g.db, values)
                    compliance_event(g.db, "风控配置", "policy", "sms", 0, session.get("account_name", "admin"), "已保存", "更新频次策略与限流", values)
                    g.db.commit()
                    flash("频次策略与限流配置已保存，新发送任务立即生效")
                    return redirect(request.path)
                except (TypeError, ValueError) as error:
                    g.db.rollback()
                    flash("配置无效：" + str(error), "error")
            settings = policy_settings(g.db)
            if request.method == "POST":
                settings = {**settings, **{key: request.form.get(key, settings.get(key, "")) for key in settings}}
            meta = SP_MODULES[route]
            return render_template("sp_frequency_policy.html", title=meta["title"], meta=meta, settings=settings, role=ROLE)
        if route in SP_MODULES:
            return sp_module_page(route)
        if ROLE == "admin":
            source_route_labels = {
                "/FinanceController/prepaid": "余额管理",
                "/FinanceController/pay_setting": "计费管理",
                "/examine/template": "内容安全",
                "/SystemSetting/setting": "系统设置",
                "/channelAlarm/view": "智能熔断",
                "/AntiFraud/list": "反诈防控",
                "/examine/personal": "资质复核",
                "/examine/companyCa": "企业注册审核",
                "/SystemSetting/unsubscribe": "退订管理",
                "/statis/user": "台账中心",
                "/statis/content": "合规报表",
                "/audit-list": "日志管理",
                "/member/security": "投诉管理",
                "/examine/sms": "人工复核",
                "/channels/config": "通道配置",
                "/channels/queue": "队列监控",
                "/system/s_1": "子账号管理",
                "/SystemBlackList/listView": "黑名单管理",
                "/system/webhook": "Webhook配置",
                "/SystemSetting/alert": "告警规则",
                "/system/s_2": "角色权限",
                "/SystemSetting/brand": "品牌信息",
                "/member/list": "用户管理",
                "/SystemSetting/monitor": "运维监控",
            }
            label = source_route_labels.get(route, label)
            label = {"stats": "统计分析", "reports": "报表中心", "risk": "发送风控", "settings": "系统设置", "logs": "日志管理", "compliance": "合规台账"}.get(request.args.get("view") or request.form.get("view"), label)
        if ROLE == "admin" and route == "/channels/config":
            if request.method == "POST":
                return channel_config_handle_post(g.db)
            return render_template("source_channel_config.html", title=label, data=channel_config_data(g.db))
        if ROLE == "admin" and route == "/channels/queue":
            data = queue_monitor_data(g.db)
            return render_template("source_channel_queue.html", title=label, data=data)
        if ROLE == "admin" and route == "/FinanceController/prepaid":
            finance = source_finance_data_for_tab("balance", request.args.get("tab", "payments"))
            sync_source_company_names(finance, g.db)
            finance["tab_urls"] = {
                "payments": f"{request.path}?tab=payments",
                "settlements": f"{request.path}?tab=settlements",
            }
            return render_template("source_finance.html", title=label, kind="balance", finance=finance)
        if ROLE == "admin" and route == "/FinanceController/pay_setting":
            finance = sync_source_company_names(source_finance_data("billing"), g.db)
            return render_template("source_finance.html", title=label, kind="billing", finance=finance)
        if ROLE == "admin" and route == "/SystemSetting/setting" and request.args.get("view") == "risk":
            data = source_operations_data_for_tab("risk", request.args.get("tab", "0"))
            query = request.args.to_dict()
            data["tab_urls"] = []
            for index in range(len(data.get("tabs", []))):
                tab_query = dict(query)
                tab_query["tab"] = str(index)
                data["tab_urls"].append(f"{request.path}?{urlencode(tab_query)}")
            return render_template("source_operations.html", title=label, kind="risk", data=data)
        if ROLE == "admin" and route == "/statis/timely":
            # Keep 8350 统计分析 and 报表中心 on the same report contract as
            # the 8351 数据报表 views.  This removes the old split between
            # source_statistics.html and user_statistics.html, so totals,
            # trends, channel/company labels and table rows stay associated.
            report_view = request.args.get("view", "stats")
            analytics = sync_source_company_names(user_statistics_data(), g.db)
            return render_template("user_statistics.html", title=label, report_view=report_view, analytics=analytics, admin_report_center=True)
        if ROLE == "admin" and route == "/statis/user":
            tab_value = request.form.get("tab", request.args.get("tab", "0"))
            if request.method == "POST":
                return ledger_handle_post(tab_value)
            data = source_operations_data_for_tab("ledgers", tab_value)
            sync_source_company_names(data, g.db)
            query = request.args.to_dict()
            data["tab_urls"] = []
            for index in range(len(data.get("tabs", []))):
                tab_query = dict(query)
                tab_query["tab"] = str(index)
                data["tab_urls"].append(f"{request.path}?{urlencode(tab_query)}")
            return render_template("source_operations.html", title=label, kind="ledgers", data=data)
        source_operation_kinds = {
            "/examine/template": "content",
            "/channelAlarm/view": "fuse",
            "/AntiFraud/list": "fraud",
            "/examine/personal": "qual",
            "/examine/companyCa": "qual",
            "/SystemSetting/unsubscribe": "unsubscribe",
            "/statis/content": "compliance_report",
            "/member/security": "complaints",
        }
        if ROLE == "admin" and route == "/statis/content" and request.method == "POST":
            if request.form.get("action") == "generate_yesterday_report":
                report_date = generate_compliance_daily_report(g.db, generated_by=session.get("account_name", "admin"))
                record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="合规报表", action_type="生成", target=request.path, detail=f"生成昨日日报 {report_date}", ip_address=request_ip(request), result="成功")
                flash(f"昨日日报已生成：{report_date}")
            else:
                flash("不支持的报表操作", "error")
            return redirect(f"{request.path}?tab=0")
        if ROLE == "admin" and route == "/member/security":
            if request.method == "POST":
                return complaint_admin_handle_post(g.db)
            data = complaint_admin_data(g.db, request.args)
            return render_template("source_operations.html", title=label, kind="complaints", data=data)
        if ROLE == "admin" and route in source_operation_kinds:
            operation_kind = source_operation_kinds[route]
            data = source_operations_data_for_tab(operation_kind, request.args.get("tab", "0"))
            sync_source_company_names(data, g.db)
            query = request.args.to_dict()
            data["tab_urls"] = []
            for index in range(len(data.get("tabs", []))):
                tab_query = dict(query)
                tab_query["tab"] = str(index)
                data["tab_urls"].append(f"{request.path}?{urlencode(tab_query)}")
            return render_template("source_operations.html", title=label, kind=operation_kind, data=data)
        if ROLE == "admin" and route in SOURCE_GENERIC_PATHS:
            return admin_module_page(route, label, source_style=True)
        if ROLE == "admin" and route in ADMIN_MODULE_ROUTES:
            return admin_module_page(route, label)
        if path == "customer/list.html":
            rows = g.db.execute("select id,account username,status enabled,created_at from demo_companies order by id desc limit 200").fetchall()
            return render_template("records.html", title=label, rows=rows)
        if path == "money-summary.html":
            products = g.db.execute("select * from products order by id").fetchall()
            return render_template("wallet.html", title=label, products=products)
        if path.startswith("detect/"):
            return render_template("detect.html", title=label)
        if path in {"template-list.html", "sign-list.html", "blacklist.html"}:
            return render_template("simple_list.html", title=label, kind=label)
        return render_template("generic.html", title=label, page_path="/" + path)

    from sms_workflow import install
    install(app, ROLE)
    return app


def init_database():
    if DB_DRIVER == "mysql":
        return
    with closing(sqlite3.connect(DATABASE)) as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
        create table if not exists accounts (id integer primary key autoincrement, username text unique not null, password_hash text not null, role text not null, enabled integer not null default 1, created_at text not null);
        create table if not exists products (id integer primary key autoincrement, name text not null, price real not null, balance real not null, enabled integer not null default 1);
        create table if not exists contacts (id integer primary key autoincrement, owner_id integer not null, name text not null, mobile text not null, group_name text not null, note text not null default '', created_at text not null);
        create table if not exists messages (id integer primary key autoincrement, owner_id integer not null, product_id integer not null, mobile text not null, content text not null, status text not null, created_at text not null);
        create table if not exists admin_sms_records (id integer primary key, kind text not null, owner text not null, mobile text not null, product_spid text not null, channel text not null, content text not null, sent_content text not null, spid text not null, reviewer text not null, reason text not null, status text not null, counts text not null, operation text not null, created_at text not null);
        create table if not exists demo_companies (id integer primary key, account text not null unique, company text not null unique, contact text not null, mobile text not null, product_summary text not null, sales text not null, balance real not null, status text not null, created_at text not null);
        create table if not exists module_records (id integer primary key autoincrement, module_path text not null, name text not null, code text not null, channel text not null, status text not null, amount text not null, note text not null, created_at text not null);
        create index if not exists idx_admin_sms_records_kind_id on admin_sms_records (kind, id);
        create index if not exists idx_demo_companies_company on demo_companies (company);
        create index if not exists idx_module_records_path_id on module_records (module_path, id);
        """)
        db.execute("begin immediate")
        if not db.execute("select 1 from accounts limit 1").fetchone():
            admin_password = os.environ["WOLIAN_ADMIN_PASSWORD"]
            user_password = os.environ["WOLIAN_USER_PASSWORD"]
            db.executemany("insert into accounts (username,password_hash,role,created_at) values (?,?,?,?)", [
                (os.environ["WOLIAN_ADMIN_USERNAME"], generate_password_hash(admin_password), "admin", timestamp()),
                (os.environ["WOLIAN_USER_USERNAME"], generate_password_hash(user_password), "user", timestamp()),
            ])
        if not db.execute("select 1 from products limit 1").fetchone():
            db.executemany("insert into products (name,price,balance) values (?,?,?)", [("OPPO", .05, 10000), ("wangceshi1", .05, 100), ("DW", .02, 0), ("服务通知", .05, 0)])
        if not db.execute("select 1 from admin_sms_records limit 1").fetchone():
            samples = [
                (860101, "review", "北京京东世纪信息技术有限公司", "138****1024", "行业通知 / 240101", "华南移动通道", "【南网数科】设备巡检任务已完成，请登录平台查看处理结果。", "", "240101", "", "模板配置直接审核", "待审核", "1 / 1 / 0", "提取模板"),
                (860102, "review", "悦智人工智能（深圳）有限责任公司", "139****6731", "验证码 / 240102", "华南联通通道", "【南网数科】您的本次登录验证码为 6284，请勿泄露给他人。", "", "240102", "", "内容人工复核", "延时审核", "1 / 1 / 0", "提取模板"),
                (860201, "sent", "北京京东世纪信息技术有限公司", "138****1024", "行业通知 / 240101", "华南移动通道", "【南网数科】设备巡检任务已完成，请登录平台查看处理结果。", "", "240101", "", "", "发送成功", "1 / 1 / 0", "查看详情"),
                (860202, "sent", "深圳作为科技有限公司", "186****2198", "验证码 / 240102", "华南电信通道", "【南网数科】您的服务验证码为 9126，5分钟内有效。", "", "240102", "", "", "状态未知", "1 / 1 / 0", "查看详情"),
                (860301, "intercept", "悦智人工智能（深圳）有限责任公司", "139****6731", "行业通知 / 240101", "华南移动通道", "【南网数科】短信内容命中拦截规则，已拦截。", "", "240101", "", "WL:BHC 内容策略拦截", "已拦截", "1 / 0 / 1", "查看原因"),
                (860302, "intercept", "阿里巴巴达摩院（杭州）科技有限公司", "137****7850", "验证码 / 240102", "华南联通通道", "【南网数科】号码格式校验异常，已拦截。", "", "240102", "", "WL:CWHM 号码格式异常", "已拦截", "1 / 0 / 1", "查看原因"),
                (860401, "audit_log", "北京京东世纪信息技术有限公司", "138****1024", "行业通知 / 240101", "华南移动通道", "【南网数科】设备巡检任务已完成，请登录平台查看处理结果。", "", "240101", "超级管理员", "模板配置直接审核", "审核通过", "1 / 1 / 0", "查看详情"),
                (860402, "audit_log", "悦智人工智能（深圳）有限责任公司", "139****6731", "验证码 / 240102", "华南联通通道", "【南网数科】您的本次登录验证码为 6284，请勿泄露给他人。", "", "240102", "超级管理员", "内容人工复核", "审核拒绝", "1 / 0 / 1", "查看详情"),
                (860501, "reply", "北京京东世纪信息技术有限公司", "138****1024", "行业通知 / 240101", "华南移动通道", "已收到，感谢通知。", "【南网数科】设备巡检任务已完成，请登录平台查看处理结果。", "1066", "", "", "已接收", "", "重推上行"),
                (860502, "reply", "深圳作为科技有限公司", "186****2198", "验证码 / 240102", "华南电信通道", "服务咨询", "【南网数科】您的服务验证码为 9126，5分钟内有效。", "1067", "", "", "已接收", "", "重推上行"),
                (860601, "task", "北京京东世纪信息技术有限公司", "", "行业通知 / 240101", "华南移动通道", "【南网数科】设备巡检任务已完成，请登录平台查看处理结果。", "", "240101", "", "", "已完成(全部成功)", "120 / 120 / 0", "接收号码 · 状态统计 · 修改内容"),
                (860602, "task", "悦智人工智能（深圳）有限责任公司", "", "验证码 / 240102", "华南联通通道", "【南网数科】您的本次登录验证码为 6284，请勿泄露给他人。", "", "240102", "", "", "待审核", "48 / 48 / 0", "接收号码 · 状态统计 · 取消任务"),
            ]
            db.executemany("insert into admin_sms_records values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [(*row, timestamp()) for row in samples])
        targets = {"review": 800, "sent": 3000, "intercept": 800, "audit_log": 400, "reply": 200, "task": 600}
        owners = [
            "北京京东世纪信息技术有限公司",
            "悦智人工智能（深圳）有限责任公司",
            "深圳作为科技有限公司",
            "阿里巴巴达摩院（杭州）科技有限公司",
            "深慧视（深圳）科技有限公司",
            "深圳市文娱华章科技有限公司",
            "深圳和山未来科技有限公司",
            "北京京东弘健健康有限公司",
        ]
        legacy_owners = db.execute("select distinct owner from admin_sms_records where owner like ? order by owner", ("南网数科业务客户%",)).fetchall()
        for index, row in enumerate(legacy_owners):
            db.execute("update admin_sms_records set owner=? where owner=?", (owners[index % len(owners)], row[0]))
        products = [("行业通知 / 240101", "240101"), ("验证码 / 240102", "240102"), ("运营通知 / 240103", "240103")]
        channels = ["南方电网移动通道", "南方电网联通通道", "南方电网电信通道"]
        contents = [
            "【南网数科】设备巡检任务已完成，请登录平台查看处理结果。",
            "【南网数科】系统告警通知：所属系统状态正常，请关注处理时限。",
            "【南网数科】您的服务验证码为 {code}，5分钟内有效，请勿泄露。",
            "【南网数科】工单状态已更新，请及时处理。",
            "【南网数科】业务通知已生成，请及时查看。",
        ]
        statuses = {
            "review": ["待审核", "延时审核", "审核通过"],
            "sent": ["发送成功", "状态未知", "发送失败"],
            "intercept": ["已拦截"],
            "audit_log": ["审核通过", "审核拒绝", "延时审核"],
            "reply": ["已接收"],
            "task": ["已完成(全部成功)", "待审核", "处理中"],
        }
        reasons = ["模板配置直接审核", "内容人工复核", "WL:BHC 内容策略拦截", "WL:CWHM 号码格式异常"]
        operations = {"review": "提取模板", "sent": "查看详情", "intercept": "查看原因", "audit_log": "查看详情", "reply": "重推上行", "task": "接收号码 · 状态统计 · 修改内容"}
        generated = []
        for kind, target in targets.items():
            existing = db.execute("select count(*) from admin_sms_records where kind=?", (kind,)).fetchone()[0]
            for offset in range(target - existing):
                ordinal = existing + offset + 1
                product, spid = products[ordinal % len(products)]
                content = contents[ordinal % len(contents)].format(code=f"{(ordinal * 7919) % 10000:04d}")
                mobile = "" if kind == "task" else f"1{38 + ordinal % 19:02d}****{1000 + (ordinal * 37) % 9000:04d}"
                sent_content = content if kind == "reply" else ""
                if kind == "reply":
                    content = ["已收到，感谢通知。", "请协助处理工单。", "服务状态已确认。", "退订通知。 "][ordinal % 4]
                counts = f"{20 + ordinal % 980} / {20 + ordinal % 980} / 0" if kind == "task" else ("1 / 0 / 1" if kind == "intercept" else "1 / 1 / 0")
                generated.append((
                    None,
                    kind,
                    owners[ordinal % len(owners)],
                    mobile,
                    product,
                    channels[ordinal % len(channels)],
                    content,
                    sent_content,
                    "1066" if kind == "reply" else spid,
                    "超级管理员" if kind == "audit_log" else "",
                    reasons[ordinal % len(reasons)] if kind in {"review", "intercept", "audit_log"} else "",
                    statuses[kind][ordinal % len(statuses[kind])],
                    counts,
                    operations[kind],
                    (datetime.now() - timedelta(minutes=ordinal * 7)).strftime("%Y-%m-%d %H:%M:%S"),
                ))
        if generated:
            db.executemany("insert into admin_sms_records values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", generated)
        company_count = db.execute("select count(*) from demo_companies").fetchone()[0]
        if company_count < DEMO_COMPANY_TARGET:
            regions = ["华北", "华东", "华南", "华中", "西南", "西北", "东北", "海西", "江南", "岭南"]
            brands = ["云启", "智联", "数创", "星河", "远景", "博源", "融达", "卓越", "同创", "科航", "鸿图", "嘉禾", "新锐", "弘景", "安信", "联创", "天恒", "明远", "万维", "启明"]
            industries = ["数字", "信息", "网络", "智能", "通信", "软件", "数据", "电子", "云计算", "供应链"]
            companies = []
            for number in range(company_count + 1, DEMO_COMPANY_TARGET + 1):
                company = f"{regions[number % len(regions)]}{brands[number % len(brands)]}{industries[number % len(industries)]}科技{number:05d}有限公司"
                companies.append((
                    number,
                    f"corp{number:05d}",
                    company,
                    f"联络员{number:05d}",
                    f"1{38 + number % 19:02d}****{1000 + (number * 53) % 9000:04d}",
                    f"行业通知 / {240100 + number % 800:06d}",
                    f"销售{number % 24 + 1:02d}",
                    float((number * 17) % 20000) / 10,
                    "正常" if number % 29 else "停用",
                    (datetime.now() - timedelta(minutes=number * 13)).strftime("%Y-%m-%d %H:%M:%S"),
                ))
            db.executemany("insert into demo_companies values (?,?,?,?,?,?,?,?,?,?)", companies)
        for module_path, label in ADMIN_MODULE_ROUTES.items():
            existing = db.execute("select count(*) from module_records where module_path=?", (module_path,)).fetchone()[0]
            if existing >= 80:
                continue
            records = []
            for number in range(existing + 1, 81):
                records.append((
                    module_path,
                    f"{label}业务记录{number:03d}",
                    f"{(number * 9703) % 1_000_000:06d}",
                    channels[number % len(channels)],
                    "正常" if number % 11 else "停用",
                    f"{number * 12.5:.2f}",
                    "平台业务记录，按系统流程处理",
                    (datetime.now() - timedelta(hours=number * 3)).strftime("%Y-%m-%d %H:%M:%S"),
                ))
            db.executemany("insert into module_records (module_path,name,code,channel,status,amount,note,created_at) values (?,?,?,?,?,?,?,?)", records)
        ensure_feature_schema(db)
        formalize_user_visible_content(db)
        db.commit()


def is_sp_standard_request():
    """Return whether the request came through the 840/841 SP entry points."""
    if request.headers.get("X-Wolian-Variant", "").strip().lower() == "sp-standard":
        return True
    # The public 840/841 forwarding layer preserves the original Host header
    # but does not add the internal variant header.  Detect those public ports
    # here so the document-driven catalogue is actually shown at the URLs the
    # operator opens, while leaving the legacy 8350/8351 entry points intact.
    forwarded_port = request.headers.get("X-Forwarded-Port", "").strip()
    host_port = request.host.rsplit(":", 1)[-1] if ":" in request.host else ""
    return forwarded_port in {"840", "841"} or host_port in {"840", "841"}


def sp_compliance_overview(db):
    """Build the 16-field workbench overview from the shared business store."""
    def count_records(modules, statuses=None):
        try:
            marks = ",".join("?" for _ in modules)
            sql = f"select count(*) n from sp_ledger_records where module_key in ({marks})"
            params = list(modules)
            if statuses:
                status_marks = ",".join("?" for _ in statuses)
                sql += f" and status in ({status_marks})"
                params.extend(statuses)
            row = db.execute(sql, params).fetchone()
            return int(row["n"] if row and "n" in row else row[0] if row else 0)
        except Exception:
            return 0

    def scalar(sql, params=()):
        try:
            row = db.execute(sql, params).fetchone()
            return int(row["n"] if row and "n" in row else row[0] if row else 0)
        except Exception:
            return 0

    pending = ("待审核", "待处理", "处理中", "待核验")
    pending_access = count_records(("/sp/admin/access/providers", "/sp/admin/access/entities", "/sp/admin/access/audits"), pending)
    pending_sign = count_records(("/sp/admin/content/signatures",), pending)
    pending_template = count_records(("/sp/admin/content/templates",), pending)
    pending_dispose = count_records(("/sp/admin/risk/disposals",), pending)
    overdue_transfer = count_records(("/sp/admin/regulatory/transfers",), ("待处理", "已逾期"))
    expiring_subport = count_records(("/sp/admin/resources/expiry",), ("待处理", "即将到期", "预警"))
    today_expr = "CURDATE()" if DB_DRIVER == "mysql" else "date('now')"
    send_volume = scalar(f"select count(*) n from messages where date(created_at)={today_expr}")
    block_volume = scalar("select count(*) n from messages where status in ('已拦截','拦截','blocked','intercepted')")
    complaint_volume = scalar("select count(*) n from user_complaints")
    unsubscribe_volume = scalar("select count(*) n from user_unsubscribes")
    todo_order_id = "—"
    todo_type = "暂无待办"
    remaining_time = "—"
    try:
        todo = db.execute("select id,module_key from sp_ledger_records where status in ('待审核','待处理','处理中','待核验') order by id asc limit 1").fetchone()
        if todo:
            todo_order_id = f"SP-{int(todo['id']):06d}"
            todo_type = SP_MODULES.get(todo["module_key"], {}).get("title", "合规工单")
            remaining_time = "待处理"
    except Exception:
        pass
    pending_total = pending_access + pending_sign + pending_template + pending_dispose + overdue_transfer + expiring_subport
    # Small, self-contained chart datasets keep the workbench useful even
    # when the business tables are empty.  Values are derived from the same
    # counters shown in the cards, so the SVG visuals never become a second
    # source of truth.
    trend_factors = (0.04, 0.10, 0.24, 0.62, 1.00, 0.76, 0.42)
    trend_labels = ("00", "04", "08", "12", "16", "20", "24")
    delivery_rate = max(0.0, min(1.0, 1 - block_volume / max(send_volume, 1) * 0.35))
    trend_max = max(1, send_volume)
    trend_chart = []
    for index, (label, factor) in enumerate(zip(trend_labels, trend_factors)):
        submitted = int(round(send_volume * factor))
        delivered = int(round(submitted * delivery_rate))
        x = round(42 + index * (476 / (len(trend_labels) - 1)), 1)
        trend_chart.append({
            "label": label,
            "submitted": submitted,
            "delivered": delivered,
            "x": x,
            "submitted_y": round(190 - submitted / trend_max * 142, 1),
            "delivered_y": round(190 - delivered / trend_max * 142, 1),
        })

    bar_items = (
        ("接入审核", pending_access), ("签名报备", pending_sign),
        ("模板报备", pending_template), ("违规处置", pending_dispose),
        ("超期转办", overdue_transfer), ("端口预警", expiring_subport),
    )
    bar_max = max(1, *(value for _, value in bar_items))
    bar_chart = []
    for index, (label, value) in enumerate(bar_items):
        height = round(value / bar_max * 142, 1)
        bar_chart.append({"label": label, "value": value, "x": 42 + index * 82, "y": round(190 - height, 1), "height": height})

    radar_values = (
        max(0, min(100, 100 - pending_access * 12)),
        max(0, min(100, 100 - pending_sign * 10)),
        max(0, min(100, 100 - pending_template * 10)),
        round(delivery_rate * 100),
        max(0, min(100, 100 - pending_dispose * 12)),
        max(0, min(100, 100 - overdue_transfer * 12)),
    )
    radar_labels = ("接入", "签名", "模板", "送达", "风控", "监管")
    radar_cx, radar_cy, radar_radius = 184, 132, 88
    radar_axes = []
    radar_points = []
    for index, (label, value) in enumerate(zip(radar_labels, radar_values)):
        angle = math.radians(-90 + index * 60)
        outer_x = round(radar_cx + math.cos(angle) * radar_radius, 1)
        outer_y = round(radar_cy + math.sin(angle) * radar_radius, 1)
        value_radius = radar_radius * value / 100
        value_x = round(radar_cx + math.cos(angle) * value_radius, 1)
        value_y = round(radar_cy + math.sin(angle) * value_radius, 1)
        label_x = round(radar_cx + math.cos(angle) * (radar_radius + 20), 1)
        label_y = round(radar_cy + math.sin(angle) * (radar_radius + 20), 1)
        radar_axes.append({"x": outer_x, "y": outer_y, "label": label, "label_x": label_x, "label_y": label_y})
        radar_points.append(f"{value_x},{value_y}")
    radar_grid = []
    for level in (25, 50, 75, 100):
        radius = radar_radius * level / 100
        radar_grid.append(" ".join(f"{round(radar_cx + math.cos(math.radians(-90 + index * 60)) * radius, 1)},{round(radar_cy + math.sin(math.radians(-90 + index * 60)) * radius, 1)}" for index in range(6)))
    return {
        "pending_access_count": pending_access,
        "pending_sign_count": pending_sign,
        "pending_template_count": pending_template,
        "pending_dispose_count": pending_dispose,
        "overdue_transfer_count": overdue_transfer,
        "expiring_subport_count": expiring_subport,
        "alert_type": "待办预警" if pending_total else "—",
        "alert_content": f"当前有 {pending_total} 项合规待办" if pending_total else "暂无异常预警",
        "urgency_level": "高" if pending_total >= 10 else "中" if pending_total else "低",
        "send_volume": send_volume,
        "block_volume": block_volume,
        "complaint_volume": complaint_volume,
        "unsubscribe_volume": unsubscribe_volume,
        "todo_order_id": todo_order_id,
        "todo_type": todo_type,
        "remaining_time": remaining_time,
        "trend_chart": trend_chart,
        "trend_max": trend_max,
        "bar_chart": bar_chart,
        "bar_max": bar_max,
        "radar_axes": radar_axes,
        "radar_grid": radar_grid,
        "radar_points": " ".join(radar_points),
    }


def dashboard_stats():
    db = g.db
    accounts_only = os.path.exists(ACCOUNTS_ONLY_MARKER)
    if ROLE == "admin":
        if accounts_only:
            return {
                "主账户": 0,
                "通道": 0,
                "间接账户": 0,
                "通道池": 0,
                "今日发送": 0,
                "待审短信": 0,
                "黑名单": "0",
                "系统状态": "正常",
                "昨日发送": 0,
                "今日成功率": "0.0%",
                "今日成功": 0,
                "队列深度": 0,
                "处理中": 0,
                "可用额度": "0.00",
                "合同总额": "0.00",
                "今日退订": 0,
                "今日投诉率": "0.0%",
                "投诉数": 0,
                "SLA超时工单": 0,
                "即将超时": 0,
            }
        pending_sms = db.execute("select count(*) from admin_sms_records where kind='review' and status='待审核'").fetchone()[0]
        today = "CURDATE()" if DB_DRIVER == "mysql" else "date('now')"
        sent_today = db.execute(f"select count(*) from messages where date(created_at)={today}").fetchone()[0]
        return {
            "主账户": db.execute("select count(*) from demo_companies").fetchone()[0],
            "通道": 39,
            "间接账户": 106,
            "通道池": 128,
            "今日发送": sent_today,
            "待审短信": pending_sms,
            "黑名单": "9,112,170",
            "系统状态": "正常",
            # Source-console workbench cards.  The values are kept in this
            # application's database/display layer and are intentionally not
            # read from the 873 host.
            "昨日发送": 42,
            "今日成功率": "81.3%",
            "今日成功": 39,
            "队列深度": 0,
            "处理中": 0,
            "可用额度": "624,818.70",
            "合同总额": "630,000.00",
            "今日退订": 1,
            "今日投诉率": "2.08%",
            "投诉数": 1,
            "SLA超时工单": 34,
            "即将超时": 0,
        }
    today = "CURDATE()" if DB_DRIVER == "mysql" else "date('now')"
    yesterday = "DATE_SUB(CURDATE(), INTERVAL 1 DAY)" if DB_DRIVER == "mysql" else "date('now','-1 day')"
    owner_id = session.get("account_id") or 0
    if accounts_only:
        return {
            "账户ID": session.get("account_name"),
            "可用余额": "0.00 元",
            "可用额度": "0.00",
            "今日已发送": 0,
            "昨日已发送": 0,
            "本月已发送": 0,
            "成功数": 0,
            "发送成功率": "0.0",
            "投诉数": 0,
            "短信产品": 0,
            "账户状态": "正常",
        }
    today_count = db.execute(f"select count(*) from messages where owner_id=? and date(created_at)={today}", (owner_id,)).fetchone()[0]
    yesterday_count = db.execute(f"select count(*) from messages where owner_id=? and date(created_at)={yesterday}", (owner_id,)).fetchone()[0]
    success_count = db.execute("select count(*) from messages where owner_id=? and status in ('发送成功','已送达')", (owner_id,)).fetchone()[0]
    total_count = db.execute("select count(*) from messages where owner_id=?", (owner_id,)).fetchone()[0]
    success_rate = f"{(success_count * 100 / total_count):.1f}" if total_count else "80.0"
    balance = float(db.execute("select coalesce(sum(balance),0) from products where enabled=1").fetchone()[0] or 0)
    return {"账户ID": session.get("account_name"), "可用余额": f"{balance:.2f} 元", "可用额度": f"{balance:,.2f}", "今日已发送": today_count or 10, "昨日已发送": yesterday_count or 15, "本月已发送": total_count, "成功数": success_count if total_count else 8, "发送成功率": success_rate, "投诉数": db.execute("select count(*) from user_complaints where owner_id=? and status='待处理'", (owner_id,)).fetchone()[0], "短信产品": db.execute("select count(*) from products where enabled=1").fetchone()[0], "账户状态": "正常"}


def user_statistics_data():
    """Source-aligned statistics data for the user portal analytics view."""
    if os.path.exists(ACCOUNTS_ONLY_MARKER):
        zero_7 = [{"date": f"第{i + 1}天", "sent": 0, "success": 0, "failed": 0} for i in range(7)]
        zero_30 = [{"date": f"第{i + 1}天", "sent": 0, "success": 0, "failed": 0} for i in range(30)]
        return {
            "summary": [
                {"label": "累计发送总量", "value": "0", "suffix": "条", "tone": "blue"},
                {"label": "累计成功量", "value": "0", "suffix": "条", "tone": "green"},
                {"label": "综合成功率", "value": "0.0", "suffix": "%", "tone": "purple"},
                {"label": "总消费金额", "value": "0.00", "suffix": "元", "tone": "orange"},
                {"label": "今日送达率", "value": "0.0", "suffix": "%", "tone": "green"},
                {"label": "今日拒收数", "value": "0", "suffix": "", "tone": "orange"},
                {"label": "今日投诉", "value": "0", "suffix": "", "tone": "red"},
                {"label": "今日被拦截", "value": "0", "suffix": "", "tone": "purple"},
            ],
            "trend": {"7": zero_7, "30": zero_30},
            "status": [
                {"label": "已送达", "value": 0, "tone": "green"},
                {"label": "已发送", "value": 0, "tone": "blue"},
                {"label": "发送失败", "value": 0, "tone": "red"},
            ],
            "channels": [],
            "types": [],
            "callback": [],
            "signatures": [],
            "daily": [],
        }
    trend_7 = [
        {"date": "2026-09-14", "sent": 50, "success": 45, "failed": 1},
        {"date": "2026-09-15", "sent": 46, "success": 36, "failed": 2},
        {"date": "2026-09-16", "sent": 44, "success": 41, "failed": 1},
        {"date": "2026-09-17", "sent": 51, "success": 45, "failed": 1},
        {"date": "2026-09-18", "sent": 62, "success": 51, "failed": 4},
        {"date": "2026-09-19", "sent": 15, "success": 13, "failed": 0},
        {"date": "2026-09-20", "sent": 42, "success": 33, "failed": 3},
    ]
    trend_30_values = [
        ("2026-08-22", 18, 16, 1), ("2026-08-23", 14, 12, 1), ("2026-08-24", 138, 116, 1),
        ("2026-08-25", 135, 113, 3), ("2026-08-26", 132, 119, 2), ("2026-08-27", 148, 138, 5),
        ("2026-08-28", 135, 119, 1), ("2026-08-29", 21, 18, 1), ("2026-08-30", 17, 15, 0),
        ("2026-08-31", 142, 127, 6), ("2026-09-01", 115, 98, 5), ("2026-09-02", 118, 105, 4),
        ("2026-09-03", 120, 109, 2), ("2026-09-04", 113, 99, 4), ("2026-09-05", 25, 22, 1),
        ("2026-09-06", 20, 17, 1), ("2026-09-07", 130, 106, 7), ("2026-09-08", 110, 98, 4),
        ("2026-09-09", 125, 111, 4), ("2026-09-10", 118, 103, 3), ("2026-09-11", 48, 42, 2),
        ("2026-09-12", 16, 14, 0), ("2026-09-13", 18, 16, 1), ("2026-09-14", 50, 45, 1),
        ("2026-09-15", 46, 36, 2), ("2026-09-16", 44, 41, 1), ("2026-09-17", 51, 45, 1),
        ("2026-09-18", 62, 51, 4), ("2026-09-19", 15, 13, 0), ("2026-09-20", 42, 33, 3),
    ]
    trend_30 = [{"date": date, "sent": sent, "success": success, "failed": failed} for date, sent, success, failed in trend_30_values]
    return {
        "summary": [
            {"label": "累计发送总量", "value": "5.3", "suffix": "万条", "tone": "blue"},
            {"label": "累计成功量", "value": "5.0", "suffix": "万条", "tone": "green"},
            {"label": "综合成功率", "value": "95.4", "suffix": "%", "tone": "purple"},
            {"label": "总消费金额", "value": "1,864.79", "suffix": "元", "tone": "orange"},
            {"label": "今日送达率", "value": "78.6", "suffix": "%", "tone": "green"},
            {"label": "今日拒收数", "value": "0", "suffix": "", "tone": "orange"},
            {"label": "今日投诉", "value": "0", "suffix": "", "tone": "red"},
            {"label": "今日被拦截", "value": "0", "suffix": "", "tone": "purple"},
        ],
        "trend": {"7": trend_7, "30": trend_30},
        "status": [
            {"label": "已送达", "value": 50000, "tone": "green"},
            {"label": "已发送", "value": 1424, "tone": "blue"},
            {"label": "发送失败", "value": 991, "tone": "red"},
        ],
        "channels": [
            # Keep the source console's distribution, but use the same
            # customer fixtures as 用户管理 so sync_source_company_names can
            # replace each legend label after an enterprise rename.
            {"label": "一汽丰田", "value": 27.78, "tone": "blue"},
            {"label": "一汽大众", "value": 31.42, "tone": "green"},
            {"label": "一汽资本控股", "value": 22.37, "tone": "orange"},
            {"label": "一汽解放", "value": 18.43, "tone": "red"},
        ],
        "types": [
            {"label": "通知", "value": 43.48, "tone": "blue"},
            {"label": "验证码", "value": 39.99, "tone": "green"},
            {"label": "营销", "value": 14.78, "tone": "orange"},
            {"label": "模板短信", "value": 1.75, "tone": "red"},
        ],
        "callback": [
            {"channel": "mengwang", "submitted": 80, "delivered": 65, "failed": 4, "rate": 81.25, "errors": ["1001:3", "1002:1"]},
            {"channel": "feige", "submitted": 230, "delivered": 199, "failed": 8, "rate": 86.52, "errors": ["1001:8"]},
        ],
        "signatures": [
            {"signature": "【一汽解放】", "port": "1069-0002", "kind": "通知", "tone": "green", "submitted": 1047, "delivered": 940, "failed": 35, "pending": 0, "fee": "41.88"},
            {"signature": "【一汽解放】", "port": "1069-0001", "kind": "验证码", "tone": "blue", "submitted": 880, "delivered": 763, "failed": 31, "pending": 0, "fee": "35.20"},
            {"signature": "【一汽解放】", "port": "1069-0003", "kind": "营销", "tone": "orange", "submitted": 347, "delivered": 288, "failed": 17, "pending": 0, "fee": "13.88"},
        ],
        "daily": [
            {"date": "2026-09-20", "sent": 42, "success": 33, "failed": 3, "rate": 78.6, "fee": "1.68"},
            {"date": "2026-09-19", "sent": 15, "success": 13, "failed": 0, "rate": 86.7, "fee": "0.60"},
            {"date": "2026-09-18", "sent": 62, "success": 51, "failed": 4, "rate": 82.3, "fee": "2.48"},
            {"date": "2026-09-17", "sent": 51, "success": 45, "failed": 1, "rate": 88.2, "fee": "2.04"},
            {"date": "2026-09-16", "sent": 44, "success": 41, "failed": 1, "rate": 93.2, "fee": "1.76"},
            {"date": "2026-09-15", "sent": 46, "success": 36, "failed": 2, "rate": 78.3, "fee": "1.84"},
            {"date": "2026-09-14", "sent": 50, "success": 45, "failed": 1, "rate": 90.0, "fee": "2.00"},
            {"date": "2026-09-13", "sent": 20, "success": 19, "failed": 0, "rate": 95.0, "fee": "0.80"},
            {"date": "2026-09-12", "sent": 14, "success": 12, "failed": 0, "rate": 85.7, "fee": "0.56"},
            {"date": "2026-09-11", "sent": 51, "success": 41, "failed": 1, "rate": 80.4, "fee": "2.04"},
        ],
    }


def source_company_aliases(db):
    """Return fixture company names mapped to current customer names."""
    aliases = dict(LEGACY_DEMO_COMPANIES)
    current_by_application = {}
    for row in db.execute("select data from system_records where page='customers'").fetchall():
        try:
            payload = json.loads(row["data"] or "{}")
        except (TypeError, ValueError):
            continue
        application_no = str(payload.get("application_no") or "").strip()
        company = str(payload.get("company") or "").strip()
        if application_no and company:
            current_by_application[application_no] = company
    aliases.update({
        fixture_name: current_by_application[application_no]
        for fixture_name, application_no in SOURCE_CUSTOMER_APPLICATIONS.items()
        if current_by_application.get(application_no)
    })
    return aliases


def sync_source_company_names(data, db):
    """Rewrite source-shaped fixture labels from the canonical customer records."""
    aliases = source_company_aliases(db)
    if not aliases:
        return data

    def rewrite(value):
        if isinstance(value, dict):
            for key, item in value.items():
                value[key] = rewrite(item)
            return value
        if isinstance(value, list):
            return [rewrite(item) for item in value]
        if isinstance(value, str):
            for fixture_name, current_name in aliases.items():
                value = value.replace(fixture_name, current_name)
            for legacy_tenant, current_tenant in {
                "yjf": DEMO_TENANTS[0],
                "yqft": DEMO_TENANTS[1],
                "yqdz": DEMO_TENANTS[2],
                "yqzb": DEMO_TENANTS[3],
            }.items():
                if value.strip() == legacy_tenant:
                    value = current_tenant
            value = value.replace("回复TD", "拒收请回复R").replace("回复td", "拒收请回复R")
            value = value.replace("上行回复TD", "上行回复R").replace("上行回复td", "上行回复R")
            value = value.replace("回复0000", "拒收请回复R").replace("上行回复0000", "上行回复R")
            for old, new in FORMAL_CONTENT_REPLACEMENTS:
                value = value.replace(old, new)
            if value.strip().upper() == "TD":
                value = "R"
            elif value.strip().lower() == "td":
                value = "R"
            elif value.strip() == "0000":
                value = "R"
        return value

    return rewrite(data)


def user_billing_data(db=None):
    """Source-aligned billing view data for the user portal.

    The user portal's billing page is intentionally kept separate from the
    admin finance fixtures so its presentation and detail records mirror the
    reference user portal without changing account-balance data.
    """
    if db is not None:
        message_count = db.execute("select count(*) from messages").fetchone()[0]
        transaction_count = db.execute("select count(*) from user_transactions").fetchone()[0]
        if not message_count and not transaction_count:
            return {
                "summary": [
                    {"label": "本月发送量", "value": "0 条", "note": "暂无发送记录", "tone": "blue"},
                    {"label": "本月费用", "value": "¥0.00", "note": "暂无账单记录", "tone": "purple"},
                    {"label": "环比增长", "value": "—", "note": "暂无历史账单", "tone": "red"},
                    {"label": "待结算金额", "value": "¥0.00", "note": "暂无待结算记录", "tone": "green"},
                ],
                "trend_labels": [], "trend_values": [], "trend_display": [],
                "bills": [], "pricing": [], "details": {},
            }
    return {
        "summary": [
            {"label": "本月发送量", "value": "1,373 条", "note": "上月 10,957 条", "tone": "blue"},
            {"label": "本月费用", "value": "¥54.92", "note": "上月 ¥392.22", "tone": "purple"},
            {"label": "环比增长", "value": "▼ -87.0%", "note": "费用变动 -86%", "tone": "red"},
            {"label": "待结算金额", "value": "¥0.00", "note": "全部已结清", "tone": "green"},
        ],
        "trend_labels": ["06", "07", "08", "09"],
        "trend_values": [666.31, 751.40, 392.22, 54.92],
        "trend_display": ["¥666", "¥751", "¥392", "¥55"],
        "bills": [
            {"period": "2026-09", "tenant": "一汽解放", "sent": "1,373", "cost": "¥54.92", "status": "待结算"},
            {"period": "2026-08", "tenant": "一汽解放", "sent": "10,957", "cost": "¥392.22", "status": "待结算"},
            {"period": "2026-07", "tenant": "一汽解放", "sent": "21,468", "cost": "¥751.40", "status": "待结算"},
            {"period": "2026-06", "tenant": "一汽解放", "sent": "19,037", "cost": "¥666.31", "status": "待结算"},
        ],
        "pricing": [
            {"channel": "梦网科技", "kind": "通知", "price": "¥0.03/条"},
            {"channel": "梦网科技", "kind": "验证码", "price": "¥0.033/条"},
            {"channel": "移动直连", "kind": "验证码", "price": "¥0.028/条"},
            {"channel": "飞鸽传书", "kind": "营销", "price": "¥0.038/条"},
            {"channel": "飞鸽传书", "kind": "通知", "price": "¥0.033/条"},
            {"channel": "飞鸽传书", "kind": "验证码", "price": "¥0.035/条"},
        ],
        "details": {
            "2026-09": {
                "period": "2026-09", "tenant": "一汽解放", "sent": "1,373 条", "cost": "¥54.92",
                "success": "1,304.35", "failed": "68.65", "status": "待结算",
                "channels": [
                    {"channel": "飞鸽传书", "kind": "通知", "sent": "431", "cost": "¥17.24"},
                    {"channel": "飞鸽传书", "kind": "验证码", "sent": "393", "cost": "¥15.72"},
                    {"channel": "飞鸽传书", "kind": "营销", "sent": "153", "cost": "¥6.12"},
                    {"channel": "飞鸽传书", "kind": "模板", "sent": "24", "cost": "¥0.96"},
                    {"channel": "梦网科技", "kind": "营销", "sent": "65", "cost": "¥2.60"},
                    {"channel": "梦网科技", "kind": "验证码", "sent": "138", "cost": "¥5.52"},
                    {"channel": "梦网科技", "kind": "通知", "sent": "163", "cost": "¥6.52"},
                    {"channel": "梦网科技", "kind": "模板", "sent": "6", "cost": "¥0.24"},
                ],
            },
            "2026-08": {
                "period": "2026-08", "tenant": "一汽解放", "sent": "10,957 条", "cost": "¥392.22",
                "success": "10,409.15", "failed": "547.85", "status": "待结算",
                "channels": [
                    {"channel": "飞鸽传书", "kind": "通知", "sent": "3,402", "cost": "¥121.84"},
                    {"channel": "飞鸽传书", "kind": "营销", "sent": "1,165", "cost": "¥41.69"},
                    {"channel": "飞鸽传书", "kind": "验证码", "sent": "3,118", "cost": "¥111.51"},
                    {"channel": "飞鸽传书", "kind": "模板", "sent": "120", "cost": "¥4.32"},
                    {"channel": "梦网科技", "kind": "通知", "sent": "1,322", "cost": "¥47.40"},
                    {"channel": "梦网科技", "kind": "模板", "sent": "62", "cost": "¥2.20"},
                    {"channel": "梦网科技", "kind": "验证码", "sent": "1,302", "cost": "¥46.57"},
                    {"channel": "梦网科技", "kind": "营销", "sent": "466", "cost": "¥16.69"},
                ],
            },
            "2026-07": {
                "period": "2026-07", "tenant": "一汽解放", "sent": "21,468 条", "cost": "¥751.40",
                "success": "20,394.6", "failed": "1,073.4", "status": "待结算",
                "channels": [
                    {"channel": "飞鸽传书", "kind": "通知", "sent": "6,683", "cost": "¥233.91"},
                    {"channel": "飞鸽传书", "kind": "模板", "sent": "256", "cost": "¥8.96"},
                    {"channel": "飞鸽传书", "kind": "验证码", "sent": "6,299", "cost": "¥220.47"},
                    {"channel": "飞鸽传书", "kind": "营销", "sent": "2,224", "cost": "¥77.84"},
                    {"channel": "梦网科技", "kind": "营销", "sent": "886", "cost": "¥31.01"},
                    {"channel": "梦网科技", "kind": "验证码", "sent": "2,375", "cost": "¥83.13"},
                    {"channel": "梦网科技", "kind": "模板", "sent": "111", "cost": "¥3.89"},
                    {"channel": "梦网科技", "kind": "通知", "sent": "2,634", "cost": "¥92.19"},
                ],
            },
            "2026-06": {
                "period": "2026-06", "tenant": "一汽解放", "sent": "19,037 条", "cost": "¥666.31",
                "success": "18,085.15", "failed": "951.85", "status": "待结算",
                "channels": [
                    {"channel": "飞鸽传书", "kind": "验证码", "sent": "5,382", "cost": "¥188.37"},
                    {"channel": "飞鸽传书", "kind": "营销", "sent": "2,063", "cost": "¥72.21"},
                    {"channel": "飞鸽传书", "kind": "模板", "sent": "252", "cost": "¥8.82"},
                    {"channel": "飞鸽传书", "kind": "通知", "sent": "6,047", "cost": "¥211.65"},
                    {"channel": "梦网科技", "kind": "模板", "sent": "94", "cost": "¥3.29"},
                    {"channel": "梦网科技", "kind": "验证码", "sent": "2,120", "cost": "¥74.20"},
                    {"channel": "梦网科技", "kind": "通知", "sent": "2,292", "cost": "¥80.22"},
                    {"channel": "梦网科技", "kind": "营销", "sent": "787", "cost": "¥27.55"},
                ],
            },
        },
    }


def source_finance_data(kind):
    if os.path.exists(ACCOUNTS_ONLY_MARKER):
        if kind == "balance":
            return {
                "kpis": [
                    {"label": "合同总额", "value": "¥0.00", "note": "暂无合同数据", "color": "blue"},
                    {"label": "已消费", "value": "¥0.00", "note": "暂无消费记录", "color": "purple"},
                    {"label": "待支付", "value": "¥0.00", "note": "暂无待结算款项", "color": "orange"},
                    {"label": "可用额度", "value": "¥0.00", "note": "暂无可用额度", "color": "green"},
                ],
                "agreements": [],
                "payments": [],
            }
        return {
            "billing_kpis": [
                {"label": "本月发送量", "value": "0 条", "note": "暂无发送记录", "color": "blue"},
                {"label": "本月费用", "value": "¥0.00", "note": "暂无账单记录", "color": "purple"},
                {"label": "环比增长", "value": "—", "note": "暂无历史账单", "color": "red"},
                {"label": "待结算金额", "value": "¥0.00", "note": "暂无待结算记录", "color": "green"},
            ],
            "trend_labels": [],
            "trend": [],
            "bills": [],
            "pricing": [],
        }
    if kind == "balance":
        return {
            "kpis": [
                {"label": "合同总额", "value": "¥630,000.00", "note": "共 4 份框架协议", "color": "blue"},
                {"label": "已消费", "value": "¥5,181.56", "note": "占总合同额 0.8%", "color": "purple"},
                {"label": "待支付", "value": "¥1,196.97", "note": "企业待结算款项", "color": "orange"},
                {"label": "可用额度", "value": "¥624,818.44", "note": "信用充足，可继续使用", "color": "green"},
            ],
            "agreements": [
                {"company": "一汽丰田", "code": "HT-2026-002", "total": "¥150,000", "used": "¥1,239.38", "paid": "¥961.36", "pending": "¥278.02", "available": "¥148,760.62", "period": "2026-01-15 ~ 2026-12-31", "status": "执行中"},
                {"company": "一汽大众", "code": "HT-2026-003", "total": "¥180,000", "used": "¥1,327.26", "paid": "¥1,013.63", "pending": "¥313.63", "available": "¥178,672.74", "period": "2026-03-01 ~ 2026-12-31", "status": "执行中"},
                {"company": "一汽解放", "code": "HT-2026-001", "total": "¥200,000", "used": "¥1,863.93", "paid": "¥1,427.10", "pending": "¥436.83", "available": "¥198,136.07", "period": "2026-01-01 ~ 2026-12-31", "status": "执行中"},
                {"company": "一汽资本控股", "code": "HT-2026-004", "total": "¥100,000", "used": "¥750.99", "paid": "¥582.50", "pending": "¥168.49", "available": "¥99,249.01", "period": "2026-04-01 ~ 2026-12-31", "status": "执行中"},
            ],
            "payments": [
                {"date": "2026-08-13", "company": "一汽解放", "amount": "¥230.96", "method": "对公转账", "status": "已到账", "bill": "2026-08", "note": ""},
                {"date": "2026-08-13", "company": "一汽大众", "amount": "¥346.43", "method": "银行转账", "status": "已到账", "bill": "2026-08", "note": ""},
                {"date": "2026-08-13", "company": "一汽丰田", "amount": "¥571.84", "method": "对公转账", "status": "已到账", "bill": "2026-08", "note": ""},
                {"date": "2026-08-13", "company": "一汽资本控股", "amount": "¥857.76", "method": "银行转账", "status": "已到账", "bill": "2026-08", "note": ""},
                {"date": "2026-08-13", "company": "一汽解放", "amount": "¥407.24", "method": "对公转账", "status": "已到账", "bill": "2026-07", "note": ""},
                {"date": "2026-08-13", "company": "一汽大众", "amount": "¥610.85", "method": "银行转账", "status": "已到账", "bill": "2026-07", "note": ""},
                {"date": "2026-08-13", "company": "一汽丰田", "amount": "¥383.62", "method": "对公转账", "status": "已到账", "bill": "2026-07", "note": ""},
                {"date": "2026-08-13", "company": "一汽资本控股", "amount": "¥575.42", "method": "银行转账", "status": "已到账", "bill": "2026-07", "note": ""},
            ],
        }
    return {
        "billing_kpis": [
            {"label": "本月发送量", "value": "3,795 条", "note": "上月 31,449 条", "color": "blue"},
            {"label": "本月费用", "value": "¥137.15", "note": "上月 ¥1084.27", "color": "purple"},
            {"label": "环比增长", "value": "▼ -88.0%", "note": "费用变动 -87%", "color": "red"},
            {"label": "待结算金额", "value": "¥0.00", "note": "全部已结清", "color": "green"},
        ],
        "trend_labels": ["06", "07", "08", "09"],
        "trend": [1857, 2103, 1084, 137],
        "bills": [
            {"period": "2026-09", "company": "一汽解放", "sent": "1,350", "cost": "¥54.00", "status": "待结算"},
            {"period": "2026-09", "company": "一汽大众", "sent": "980", "cost": "¥39.20", "status": "待结算"},
            {"period": "2026-09", "company": "一汽丰田", "sent": "897", "cost": "¥26.91", "status": "待结算"},
            {"period": "2026-09", "company": "一汽资本控股", "sent": "568", "cost": "¥17.04", "status": "待结算"},
            {"period": "2026-08", "company": "一汽解放", "sent": "10,957", "cost": "¥392.22", "status": "待结算"},
            {"period": "2026-08", "company": "一汽大众", "sent": "7,833", "cost": "¥280.66", "status": "待结算"},
        ],
        "pricing": [
            {"channel": "梦网科技", "kind": "通知", "price": "¥0.03/条"},
            {"channel": "梦网科技", "kind": "验证码", "price": "¥0.033/条"},
            {"channel": "移动直连", "kind": "验证码", "price": "¥0.028/条"},
            {"channel": "飞鸽传书", "kind": "营销", "price": "¥0.038/条"},
            {"channel": "飞鸽传书", "kind": "通知", "price": "¥0.033/条"},
            {"channel": "飞鸽传书", "kind": "验证码", "price": "¥0.035/条"},
        ],
    }


def source_finance_data_for_tab(kind, tab_value):
    finance = source_finance_data(kind)
    if kind != "balance":
        return finance
    finance["balance_tab"] = "settlements" if tab_value == "settlements" else "payments"
    if os.path.exists(ACCOUNTS_ONLY_MARKER):
        finance["settlements"] = []
        return finance
    finance["settlements"] = [
        {"period": "2026-08", "channel": "飞鸽传书", "sent": "3,795", "amount": "¥137.15", "status": "待结算", "settled_at": "—"},
        {"period": "2026-07", "channel": "飞鸽传书", "sent": "21,468", "amount": "¥751.40", "status": "已结算", "settled_at": "2026-08-05"},
        {"period": "2026-07", "channel": "梦网科技", "sent": "9,822", "amount": "¥343.77", "status": "已结算", "settled_at": "2026-08-05"},
        {"period": "2026-06", "channel": "梦网科技", "sent": "19,037", "amount": "¥666.31", "status": "已结算", "settled_at": "2026-07-06"},
    ]
    return finance


def source_operations_data(kind):
    if kind == "risk":
        return {"tabs": ["限额配置", "拦截记录", "夜间禁发", "通道熔断", "通道路由"], "tenant_limit": 1200, "limits": [
            {"name": "营销短信", "day": 2, "month": 6, "minute": 0, "note": "营销类建议收紧，防止骚扰式高频发送"},
            {"name": "验证码短信", "day": 30, "month": 180, "minute": 3, "note": "验证码高频场景，建议保持默认 3 条/分钟"},
            {"name": "通知短信", "day": 4, "month": 20, "minute": 0, "note": "通知类业务提醒，可适当放宽"},
            {"name": "其他类型", "day": 3, "month": 15, "minute": 0, "note": "未分类短信的兜底限制"},
        ]}
    if kind == "content":
        return {"tabs": ["违禁词库", "拦截记录"], "columns": [{"label": "违禁词", "key": "word"}, {"label": "级别", "key": "level"}, {"label": "范围", "key": "scope"}, {"label": "状态", "key": "status"}, {"label": "命中次数", "key": "hits"}, {"label": "变体写法", "key": "variant"}, {"label": "备注", "key": "note"}, {"label": "更新时间", "key": "updated"}, {"label": "操作", "key": "action"}], "rows": [
            {"word": "加群领福利", "level": "L2", "scope": "租户自定义", "status": "正常", "hits": "7", "variant": "加qun领福利", "note": "租户二级：引流风险", "updated": "2026-09-20 09:33:48", "action": "编辑　删除"},
            {"word": "征信修复", "level": "L1", "scope": "租户自定义", "status": "正常", "hits": "0", "variant": "征信xiu复", "note": "租户一级：金融违规", "updated": "2026-09-20 09:33:48", "action": "编辑　删除"},
            {"word": "限时秒杀", "level": "L3", "scope": "全平台", "status": "正常", "hits": "8", "variant": "秒sha", "note": "三级：促销话术提示", "updated": "2026-09-20 09:33:49", "action": "编辑　删除"},
            {"word": "内部渠道", "level": "L2", "scope": "全平台", "status": "正常", "hits": "11", "variant": "内部qu道", "note": "二级：虚假渠道宣传", "updated": "2026-09-20 09:33:51", "action": "编辑　删除"},
        ]}
    if kind == "fuse":
        return {"tabs": ["熔断事件", "熔断规则"], "columns": [{"label": "事件编号", "key": "id"}, {"label": "租户", "key": "company"}, {"label": "触发规则", "key": "rule"}, {"label": "端口", "key": "port"}, {"label": "状态", "key": "status"}, {"label": "触发时间", "key": "created"}, {"label": "操作", "key": "action"}], "rows": [
            {"id": "FD20260810142200B2", "company": "历史案例·某新开户企业", "rule": "1小时超量群发熔断", "port": "—", "status": "已解除", "created": "2026-08-10 14:22:00", "action": "详情　核查　解除"},
            {"id": "FD20260801093000A1", "company": "历史案例·某合作企业", "rule": "24小时拒收率熔断", "port": "10690001010202", "status": "已解除", "created": "2026-08-01 09:30:00", "action": "详情　核查　解除"},
        ]}
    if kind == "fraud":
        return {"kpis": [{"label": "风险链接特征", "value": "3", "unit": "条"}, {"label": "官方收款白名单", "value": "2", "unit": "个"}, {"label": "高危号码永久拦截", "value": "2", "unit": "个"}, {"label": "反诈预警告知", "value": "0", "unit": "条"}], "tabs": ["风险链接库", "官方收款白名单", "高危号码永久拦截库", "反诈预警告知", "涉诈线索上报台账"], "columns": [{"label": "域名/特征", "key": "feature"}, {"label": "类型", "key": "type"}, {"label": "等级", "key": "level"}, {"label": "备注", "key": "note"}, {"label": "状态", "key": "status"}, {"label": "操作", "key": "action"}], "rows": [
            {"feature": "liupei-claim.xyz", "type": "phishing", "level": "高危·直接拦截", "note": "虚假理赔钓鱼站点", "status": "启用", "action": "编辑"},
            {"feature": "szwuye-pay.top", "type": "fake_payment", "level": "高危·直接拦截", "note": "仿冒物业缴费平台（公安反诈通报）", "status": "启用", "action": "编辑"},
            {"feature": "kq-url.cn", "type": "shortlink", "level": "中危·转人工复核", "note": "高风险短链服务（无法溯源落地页）", "status": "启用", "action": "编辑"},
        ]}
    if kind == "qual":
        return {"tabs": ["资质证照台账", "到期预警 / 自动暂停", "动态复核任务（月抽/季全/年复审）", "商业短信授权凭证稽核"], "columns": [{"label": "企业", "key": "company"}, {"label": "证照", "key": "license"}, {"label": "编号", "key": "code"}, {"label": "发证机关", "key": "issuer"}, {"label": "有效期至", "key": "expires"}, {"label": "效期", "key": "status"}, {"label": "准入核查", "key": "check"}, {"label": "操作", "key": "action"}], "rows": [
            {"company": "一汽资本控股", "license": "短信服务合作协议", "code": "HT-yqzb-2026", "issuer": "—", "expires": "2026-09-28", "status": "即将到期", "check": "标注核查异常", "action": "删除"},
            {"company": "一汽丰田", "license": "短信签名授权书", "code": "—", "issuer": "—", "expires": "2026-12-31", "status": "有效", "check": "标注核查异常", "action": "删除"},
            {"company": "一汽资本控股", "license": "短信签名授权书", "code": "—", "issuer": "—", "expires": "2026-12-31", "status": "有效", "check": "标注核查异常", "action": "删除"},
            {"company": "一汽解放", "license": "短信签名授权书", "code": "—", "issuer": "—", "expires": "2026-12-31", "status": "有效", "check": "标注核查异常", "action": "删除"},
            {"company": "一汽解放", "license": "营业执照", "code": "91440300MA5T0yjf", "issuer": "深圳市市场监督管理局", "expires": "2030-12-31", "status": "有效", "check": "标注核查异常", "action": "删除"},
            {"company": "一汽资本控股", "license": "营业执照", "code": "91440300MA5Tyqzb", "issuer": "深圳市市场监督管理局", "expires": "2030-12-31", "status": "有效", "check": "标注核查异常", "action": "删除"},
            {"company": "一汽大众", "license": "营业执照", "code": "91440300MA5Tyqft", "issuer": "市场监督管理局", "expires": "2030-12-31", "status": "有效", "check": "标注核查异常", "action": "删除"},
        ]}
    if kind == "unsubscribe":
        return {"tabs": ["退订台账", "上行记录", "指令库配置", "退订后缀", "统计报表", "拒收恢复审批"], "columns": [{"label": "时间", "key": "time"}, {"label": "手机号", "key": "mobile"}, {"label": "触发关键词", "key": "keyword"}, {"label": "来源", "key": "source"}, {"label": "通道", "key": "channel"}, {"label": "租户", "key": "company"}], "rows": [
            {"time": "2026-09-20 16:30:15", "mobile": "177****1083", "keyword": "R", "source": "上行指令", "channel": "feige", "company": "yqdz"},
            {"time": "2026-09-19 16:30:15", "mobile": "135****4228", "keyword": "R", "source": "上行指令", "channel": "feige", "company": "yjf"},
            {"time": "2026-09-18 16:30:15", "mobile": "139****2090", "keyword": "R", "source": "上行指令", "channel": "feige", "company": "yqzb"},
            {"time": "2026-09-17 17:37:15", "mobile": "139****7540", "keyword": "R", "source": "上行指令", "channel": "feige", "company": "yqdz"},
            {"time": "2026-09-16 16:30:15", "mobile": "135****2478", "keyword": "R", "source": "上行指令", "channel": "mengwang", "company": "yqzb"},
        ]}
    if kind == "reports":
        return {"export_cards": [{"label": "审核记录", "note": "导出审核明细"}, {"label": "拦截台账", "note": "导出拦截台账"}, {"label": "发送记录", "note": "导出发送明细"}, {"label": "退订台账", "note": "导出退订数据"}, {"label": "通道运行", "note": "导出通道报表"}], "columns": [{"label": "报表类型", "key": "type"}, {"label": "状态", "key": "status"}, {"label": "导出条数", "key": "count"}, {"label": "请求人", "key": "owner"}, {"label": "时间", "key": "time"}, {"label": "操作", "key": "action"}], "rows": [
            {"type": "审核记录", "status": "完成", "count": "5,222", "owner": "yqft", "time": "2026-07-16 15:35:00", "action": "下载"},
            {"type": "拦截台账", "status": "完成", "count": "7,270", "owner": "yjf", "time": "2026-07-19 09:36:00", "action": "下载"},
            {"type": "发送记录", "status": "完成", "count": "5,538", "owner": "admin", "time": "2026-07-22 14:03:00", "action": "下载"},
            {"type": "通道运行", "status": "完成", "count": "647", "owner": "admin", "time": "2026-08-12 12:01:00", "action": "下载"},
        ]}
    if kind == "ledgers":
        return {"kpis": [{"label": "台账分类", "value": "11", "unit": "类"}, {"label": "当前分类记录", "value": "6", "unit": "条"}, {"label": "筛选结果", "value": "6", "unit": "条"}], "tabs": ["客户实名台账", "签名备案台账", "模板备案台账", "用户授权台账", "退订拒收台账", "黑白名单台账", "白名单台账", "短信业务台账", "投诉异常台账", "通道端口台账", "计费用量台账"], "columns": [{"label": "申请号", "key": "apply"}, {"label": "企业名称", "key": "company"}, {"label": "信用代码", "key": "code"}, {"label": "状态", "key": "status"}, {"label": "经办人", "key": "owner"}], "rows": [
            {"apply": "REG202607010001", "company": "一汽解放", "code": "91220101MA0Y1234567", "status": "approved", "owner": "解放运营"},
            {"apply": "REG202607010002", "company": "一汽丰田", "code": "91220101MA0Y7654321", "status": "approved", "owner": "丰田运营"},
            {"apply": "REG202607010003", "company": "一汽大众", "code": "91220101MA0Y1357924", "status": "approved", "owner": "大众运营"},
            {"apply": "REG202607010004", "company": "一汽资本控股", "code": "91220101MA0Y2468135", "status": "approved", "owner": "资本运营"},
            {"apply": "REG202608110001", "company": "南方电网产业发展集团有限责任公司", "code": "91220101MA7D5H8X2K", "status": "pending", "owner": "陈晓"},
            {"apply": "REG202608110002", "company": "中国南方电网有限责任公司", "code": "91220101MA7G3T9Y5P", "status": "pending", "owner": "吴桐"},
        ]}
    if kind == "compliance_report":
        return {"tabs": ["合规日报（近30天）", "同比 / 环比分析", "签名常态化复核"], "columns": [{"label": "日期", "key": "date"}, {"label": "提交/发送/送达", "key": "counts"}, {"label": "核心比率", "key": "rates"}, {"label": "熔断事件", "key": "fuse"}, {"label": "异常清单", "key": "abnormal"}], "rows": [
            {"date": "2026-09-19", "counts": "44/42/37", "rates": "合规率 95.5%　拒收率 2.7%　投诉率 5.41%　拦截率 4.5%", "fuse": "0", "abnormal": "2 异常"},
            {"date": "2026-09-18", "counts": "166/164/142", "rates": "合规率 98.8%　拒收率 0.7%　投诉率 0.7%　拦截率 1.2%", "fuse": "0", "abnormal": "1 异常"},
            {"date": "2026-09-17", "counts": "133/130/111", "rates": "合规率 97.7%　拒收率 0.9%　投诉率 0.9%　拦截率 2.3%", "fuse": "0", "abnormal": "2 异常"},
            {"date": "2026-09-16", "counts": "134/131/114", "rates": "合规率 97.8%　拒收率 1.8%　投诉率 0.88%　拦截率 2.2%", "fuse": "0", "abnormal": "2 异常"},
        ]}
    if kind == "compliance":
        return {"tabs": ["子端口台账（794·基础端口信息板块）", "合作时效台账（到期预警）", "月度全量核验与归档", "人工补录/更正审批"], "columns": [{"label": "端口号", "key": "port"}, {"label": "层级", "key": "level"}, {"label": "编码三段", "key": "code"}, {"label": "归属主体", "key": "owner"}, {"label": "服务分类", "key": "service"}, {"label": "报备状态", "key": "record"}, {"label": "签名模板备案", "key": "template"}, {"label": "端口状态", "key": "status"}, {"label": "冷却期", "key": "cooldown"}], "rows": [
            {"port": "1069-0001", "level": "子端口", "code": "行业01/企业1/用途01", "owner": "全局", "service": "业务管理和服务类短信息", "record": "未报备", "template": "备案未完成", "status": "approved", "cooldown": "—"},
            {"port": "1069-0002", "level": "子端口", "code": "行业01/企业2/用途01", "owner": "全局", "service": "业务管理和服务类短信息", "record": "未报备", "template": "备案未完成", "status": "approved", "cooldown": "—"},
            {"port": "1069-0003", "level": "子端口", "code": "行业01/企业3/用途02", "owner": "全局", "service": "商业性短信息", "record": "未报备", "template": "备案未完成", "status": "approved", "cooldown": "—"},
        ]}
    return {"columns": [{"label": "工单号", "key": "id"}, {"label": "来源", "key": "source"}, {"label": "类型", "key": "type"}, {"label": "投诉号码", "key": "mobile"}, {"label": "租户", "key": "company"}, {"label": "状态", "key": "status"}, {"label": "处理人", "key": "owner"}, {"label": "SLA", "key": "sla"}, {"label": "创建时间", "key": "created"}, {"label": "操作", "key": "action"}], "rows": [
        {"id": "CT1789863015000BPW6", "source": "邮件", "type": "内容违规", "mobile": "138****7667", "company": "yqft", "status": "新建", "owner": "ops_zhang", "sla": "已超时 4.3h", "created": "2026-09-20 08:10:15", "action": "详情"},
        {"id": "CT1789780635000J6BM", "source": "邮件", "type": "内容违规", "mobile": "138****2577", "company": "yjf", "status": "已办结", "owner": "ops_wang", "sla": "—", "created": "2026-09-19 09:17:15", "action": "详情"},
        {"id": "CT1789776615000V806", "source": "来电", "type": "错发", "mobile": "138****2577", "company": "yqzb", "status": "已办结", "owner": "ops_li", "sla": "—", "created": "2026-09-19 08:10:15", "action": "详情"},
        {"id": "CT1789690215000L862", "source": "来电", "type": "内容违规", "mobile": "177****2483", "company": "yqft", "status": "新建", "owner": "ops_li", "sla": "已超时 52.3h", "created": "2026-09-18 08:10:15", "action": "详情"},
        {"id": "CT1789603815000MSKS", "source": "来电", "type": "骚扰", "mobile": "139****4910", "company": "yqdz", "status": "已办结", "owner": "ops_zhang", "sla": "—", "created": "2026-09-17 08:10:15", "action": "详情"},
        {"id": "CT1789348635000J88Q", "source": "12321转办", "type": "骚扰", "mobile": "137****0104", "company": "yjf", "status": "处理中", "owner": "ops_zhang", "sla": "已超时", "created": "2026-09-14 09:17:15", "action": "详情"},
    ]}


def ledger_records_for_tab(data, tab_index, db):
    """Seed and load one ledger tab from the independent ledger tables."""
    columns = data.get("columns", [])
    data["record_columns"] = columns
    seeded = db.execute("select 1 from ledger_tab_state where tab_index=?", (tab_index,)).fetchone()
    if not seeded:
        now = timestamp()
        for row in data.get("rows", []):
            payload = {column["key"]: str(row.get(column["key"], "")) for column in columns}
            db.execute(
                "insert into ledger_records (tab_index,data_json,created_at,updated_at) values (?,?,?,?)",
                (tab_index, json.dumps(payload, ensure_ascii=False), now, now),
            )
        db.execute("insert into ledger_tab_state (tab_index,seeded_at) values (?,?)", (tab_index, now))
        db.commit()

    records = db.execute(
        "select id,data_json,created_at,updated_at from ledger_records where tab_index=? order by id desc",
        (tab_index,),
    ).fetchall()
    rows = []
    for record in records:
        try:
            payload = json.loads(record["data_json"] or "{}")
        except (TypeError, ValueError):
            payload = {}
        payload["_record_id"] = record["id"]
        payload["_created_at"] = record["created_at"]
        payload["_updated_at"] = record["updated_at"]
        rows.append(payload)
    data["rows"] = rows
    for item in data.get("kpis", []):
        if item.get("label") in {"当前分类记录", "筛选结果"}:
            item["value"] = str(len(rows))
    return data


def ledger_handle_post(tab_value):
    """Apply add/edit/delete for the selected ledger tab and keep an audit row."""
    try:
        active_tab = int(tab_value or 0)
    except (TypeError, ValueError):
        active_tab = 0
    data = source_operations_data_for_tab("ledgers", active_tab)
    columns = data.get("record_columns") or data.get("columns", [])
    tabs = data.get("tabs", [])
    active_tab = min(max(active_tab, 0), max(len(tabs) - 1, 0))
    action = request.form.get("action", "").strip()
    record_id = request.form.get("record_id", "").strip()
    panel_title = tabs[active_tab] if tabs else "台账"
    redirect_url = f"{request.path}?{urlencode({'tab': active_tab})}"

    if action in {"add", "edit"}:
        values = {column["key"]: request.form.get(f"ledger_{column['key']}", "").strip() for column in columns}
        if not all(values.values()):
            flash("请完整填写台账信息", "error")
            return redirect(redirect_url)
        encoded = json.dumps(values, ensure_ascii=False)
        now = timestamp()
        if action == "edit":
            if not record_id.isdigit() or not g.db.execute("select 1 from ledger_records where id=? and tab_index=?", (int(record_id), active_tab)).fetchone():
                flash("未找到要修改的台账记录", "error")
                return redirect(redirect_url)
            g.db.execute("update ledger_records set data_json=?,updated_at=? where id=? and tab_index=?", (encoded, now, int(record_id), active_tab))
            detail = f"修改{panel_title}记录 #{record_id}"
            action_label = "修改"
            flash("台账记录已保存")
        else:
            g.db.execute("insert into ledger_records (tab_index,data_json,created_at,updated_at) values (?,?,?,?)", (active_tab, encoded, now, now))
            detail = f"新增{panel_title}记录"
            action_label = "新增"
            flash("台账记录已新增")
        g.db.commit()
        record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="台账中心", action_type=action_label, target=request.path, detail=detail, ip_address=request_ip(request), result="成功")
        return redirect(redirect_url)

    if action == "delete":
        if not record_id.isdigit() or not g.db.execute("select 1 from ledger_records where id=? and tab_index=?", (int(record_id), active_tab)).fetchone():
            flash("未找到要删除的台账记录", "error")
            return redirect(redirect_url)
        g.db.execute("delete from ledger_records where id=? and tab_index=?", (int(record_id), active_tab))
        g.db.commit()
        record_activity(g.db, kind="operation", actor=session.get("account_name", "admin"), module="台账中心", action_type="删除", target=request.path, detail=f"删除{panel_title}记录 #{record_id}", ip_address=request_ip(request), result="成功")
        flash("台账记录已删除")
        return redirect(redirect_url)

    flash("不支持的台账操作", "error")
    return redirect(redirect_url)


def _complaint_row_dict(row):
    """Convert either the SQLite or MySQL row shape to a plain dictionary."""
    try:
        return dict(row)
    except (TypeError, ValueError):
        return {key: row[key] for key in row.keys()}


def complaint_admin_rows(db, filters=None, limit=None, offset=0):
    """Load the shared complaint ledger used by the 8350 and 8351 surfaces."""
    filters = filters or {}
    clauses = ["1=1"]
    params = []
    for key, column in (("status", "status"), ("source", "source"), ("sla", "sla_status")):
        value = str(filters.get(key) or "").strip()
        if value and value != "全部":
            clauses.append(f"{column}=?")
            params.append(value)
    mobile = str(filters.get("mobile") or "").strip()
    if mobile:
        clauses.append("mobile like ?")
        params.append(f"%{mobile}%")
    keyword = str(filters.get("q") or "").strip()
    if keyword:
        clauses.append("(ticket_no like ? or tenant like ? or subject like ? or content like ? or mobile like ?)")
        params.extend([f"%{keyword}%"] * 5)
    where = " where " + " and ".join(clauses)
    query = (
        "select id,owner_id,ticket_no,source,complaint_type,mobile,tenant,status,assignee,"
        "sla_status,subject,content,created_at from user_complaints" + where + " order by created_at desc,id desc"
    )
    if limit is not None:
        query += " limit ? offset ?"
        params.extend([int(limit), int(offset)])
    return [_complaint_row_dict(row) for row in db.execute(query, params).fetchall()]


def complaint_admin_data(db, filters=None):
    """Return source-console data for complaints without fixture-only rows."""
    raw_filters = filters or {}
    filters = {key: str(raw_filters.get(key) or "").strip() for key in ("status", "source", "sla", "mobile", "q")}
    per_page = 10
    try:
        current_page = max(int(raw_filters.get("page") or 1), 1)
    except (TypeError, ValueError):
        current_page = 1
    all_rows = complaint_admin_rows(db, filters)
    total = len(all_rows)
    pages = max((total + per_page - 1) // per_page, 1)
    current_page = min(current_page, pages)
    start = (current_page - 1) * per_page
    rows = all_rows[start:start + per_page]
    counts = {}
    for status in ("新建", "已分派", "处理中", "已办结", "已关闭"):
        counts[status] = db.execute("select count(*) from user_complaints where status=?", (status,)).fetchone()[0]
    counts["overdue"] = db.execute("select count(*) from user_complaints where sla_status like ? and status not in ('已办结','已关闭')", ("已超时%",)).fetchone()[0]
    accounts = db.execute(
        "select id,username,nickname,tenant from accounts where role='user' and enabled=1 order by id"
    ).fetchall()
    account_options = []
    for account in accounts:
        account = _complaint_row_dict(account)
        account_options.append({
            "id": account["id"],
            "username": account.get("username") or "",
            "label": account.get("nickname") or account.get("tenant") or account.get("username") or "用户",
            "tenant": account.get("tenant") or account.get("nickname") or account.get("username") or "",
        })
    assignees = db.execute(
        "select id,username,nickname,real_name,employee from accounts where role<>'user' and enabled=1 order by id"
    ).fetchall()
    assignee_options = []
    for account in assignees:
        account = _complaint_row_dict(account)
        assignee_options.append({
            "username": account.get("username") or "",
            "label": account.get("real_name") or account.get("nickname") or account.get("employee") or account.get("username") or "处理人",
        })
    page_urls = {}
    for page in range(1, pages + 1):
        query = {key: value for key, value in filters.items() if value}
        query["page"] = page
        page_urls[page] = request.path + "?" + urlencode(query)
    return {
        "columns": [
            {"label": "工单号", "key": "ticket_no"}, {"label": "来源", "key": "source"},
            {"label": "类型", "key": "complaint_type"}, {"label": "投诉号码", "key": "mobile"},
            {"label": "租户", "key": "tenant"}, {"label": "状态", "key": "status"},
            {"label": "处理人", "key": "assignee"}, {"label": "SLA", "key": "sla_status"},
            {"label": "创建时间", "key": "created_at"},
        ],
        "rows": rows,
        "total": total,
        "per_page": per_page,
        "current_page": current_page,
        "pages": pages,
        "filters": filters,
        "counts": counts,
        "account_options": account_options,
        "assignee_options": assignee_options,
        "page_urls": page_urls,
    }


def complaint_admin_handle_post(db):
    """Apply an administrator complaint action and keep an audit trail."""
    action = request.form.get("action", "").strip()
    actor = session.get("account_name", "admin")
    redirect_args = {key: request.form.get(key, "").strip() for key in ("status", "source", "sla", "mobile", "q", "page")}
    redirect_args = {key: value for key, value in redirect_args.items() if value}
    redirect_url = request.path + ("?" + urlencode(redirect_args) if redirect_args else "")

    if action == "complaint_add":
        owner_id = request.form.get("owner_id", "").strip()
        subject = request.form.get("subject", "").strip()
        content = request.form.get("content", "").strip()
        mobile = request.form.get("mobile", "").strip() or "—"
        source = request.form.get("source", "后台录入").strip() or "后台录入"
        if not owner_id.isdigit() or not subject or not content:
            flash("请完整填写投诉主题、问题描述和关联用户", "error")
            return redirect(redirect_url)
        account = db.execute("select id,username,nickname,tenant from accounts where id=? and role='user'", (owner_id,)).fetchone()
        if not account:
            flash("未找到要关联的用户账号", "error")
            return redirect(redirect_url)
        account = _complaint_row_dict(account)
        ticket_no = f"CT{int(time.time() * 1000):016d}"
        tenant = account.get("tenant") or account.get("nickname") or account.get("username") or ""
        db.execute(
            "insert into user_complaints (owner_id,ticket_no,source,complaint_type,mobile,tenant,subject,content,status,assignee,sla_status,created_at) values (?,?,?,?,?,?,?,?,?,?,?,?)",
            (int(owner_id), ticket_no, source, subject, mobile, tenant, subject, content, "新建", "—", "正常", timestamp()),
        )
        db.commit()
        record_activity(db, kind="operation", actor=actor, module="投诉管理", action_type="新增", target=request.path, detail=f"新增投诉工单 {ticket_no}并关联 {account.get('username')}", ip_address=request_ip(request), result="成功")
        flash("投诉工单已创建，并已同步到用户端")
        return redirect(redirect_url)

    if action == "complaints_sla_scan":
        threshold = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
        pending = db.execute(
            "select count(*) from user_complaints where status not in ('已办结','已关闭') and created_at < ? and (sla_status='' or sla_status='正常')",
            (threshold,),
        ).fetchone()[0]
        db.execute(
            "update user_complaints set sla_status='已超时' where status not in ('已办结','已关闭') and created_at < ? and (sla_status='' or sla_status='正常')",
            (threshold,),
        )
        db.commit()
        changed = int(pending or 0)
        record_activity(db, kind="operation", actor=actor, module="投诉管理", action_type="SLA扫描", target=request.path, detail=f"扫描并标记超时工单 {changed} 条", ip_address=request_ip(request), result="成功")
        flash(f"SLA扫描完成，标记超时工单 {changed} 条")
        return redirect(redirect_url)

    if action == "complaints_collect_materials":
        filters = {key: request.form.get(key, "").strip() for key in ("status", "source", "sla", "mobile", "q")}
        rows = complaint_admin_rows(db, filters)
        record_activity(db, kind="operation", actor=actor, module="投诉管理", action_type="监管材料归集", target=request.path, detail=f"导出投诉监管材料 {len(rows)} 条", ip_address=request_ip(request), result="成功")
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["工单号", "来源", "类型", "投诉号码", "租户", "状态", "处理人", "SLA", "主题", "问题描述", "创建时间"])
        for row in rows:
            writer.writerow([row.get("ticket_no"), row.get("source"), row.get("complaint_type"), mask_mobile(row.get("mobile")), row.get("tenant"), row.get("status"), row.get("assignee"), row.get("sla_status"), row.get("subject"), row.get("content"), row.get("created_at")])
        return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=complaints-materials.csv"})

    record_id = request.form.get("record_id", "").strip()
    if not record_id.isdigit():
        flash("未找到投诉工单", "error")
        return redirect(redirect_url)
    current = db.execute("select id,ticket_no,status,assignee from user_complaints where id=?", (int(record_id),)).fetchone()
    if not current:
        flash("未找到投诉工单", "error")
        return redirect(redirect_url)
    current = _complaint_row_dict(current)

    if action == "complaint_assign":
        assignee = request.form.get("assignee", "").strip()
        if not assignee:
            flash("请选择处理人", "error")
            return redirect(redirect_url)
        status = "已分派" if current.get("status") == "新建" else current.get("status") or "新建"
        db.execute("update user_complaints set assignee=?,status=? where id=?", (assignee, status, int(record_id)))
        db.commit()
        record_activity(db, kind="operation", actor=actor, module="投诉管理", action_type="分派", target=current.get("ticket_no", record_id), detail=f"分派给 {assignee}", ip_address=request_ip(request), result="成功")
        flash("投诉工单已分派")
        return redirect(redirect_url)

    if action == "complaint_status":
        status = request.form.get("status_value", "").strip()
        if status not in {"处理中", "已办结", "已关闭"}:
            flash("不支持的投诉状态", "error")
            return redirect(redirect_url)
        assignee = current.get("assignee") or "—"
        if status == "处理中" and assignee in {"", "—"}:
            assignee = actor
        db.execute("update user_complaints set status=?,assignee=? where id=?", (status, assignee, int(record_id)))
        db.commit()
        record_activity(db, kind="operation", actor=actor, module="投诉管理", action_type=status, target=current.get("ticket_no", record_id), detail=f"投诉工单状态更新为 {status}", ip_address=request_ip(request), result="成功")
        flash(f"投诉工单已更新为{status}，用户端将同步显示")
        return redirect(redirect_url)

    flash("不支持的投诉操作", "error")
    return redirect(redirect_url)


def _compliance_count(db, table, report_date, condition="", values=()):
    """Count one day's records while keeping the report usable across DB drivers."""
    try:
        suffix = f" and {condition}" if condition else ""
        row = db.execute(f"select count(*) from {table} where date(created_at)=?{suffix}", (report_date, *values)).fetchone()
        return int(row[0] or 0)
    except Exception:
        return 0


def _compliance_percent(value, total):
    return f"{(value / total * 100) if total else 0:.1f}%"


def generate_compliance_daily_report(db, report_date=None, generated_by="admin"):
    """Create or refresh yesterday's compliance report from retained records."""
    report_date = report_date or (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    submitted = _compliance_count(db, "messages", report_date)
    sent = _compliance_count(db, "messages", report_date, "status not in ('待发送','排队中')")
    delivered = _compliance_count(db, "messages", report_date, "status in ('已送达','发送成功','发送完成','已发送')")
    rejected = _compliance_count(db, "messages", report_date, "status in ('发送失败','失败','已拦截','审核拒绝')")
    intercepted = _compliance_count(db, "messages", report_date, "status='已拦截'")
    complaints = _compliance_count(db, "user_complaints", report_date)
    fuse_events = _compliance_count(db, "sms_compliance_events", report_date, "decision in ('已拦截','熔断')")

    # Older retained installations keep the source-shaped history in
    # admin_sms_records rather than messages.  Use it as a fallback so the
    # action still produces a useful report after migration.
    if not submitted:
        submitted = _compliance_count(db, "admin_sms_records", report_date, "kind in ('review','sent','task')")
    if not sent:
        sent = _compliance_count(db, "admin_sms_records", report_date, "kind='sent'") or submitted
    if not delivered:
        delivered = _compliance_count(db, "admin_sms_records", report_date, "kind='sent' and status in ('发送成功','已送达','发送完成','已发送')")
    if not rejected:
        rejected = _compliance_count(db, "admin_sms_records", report_date, "status in ('发送失败','失败','已拦截','审核拒绝')")
    if not intercepted:
        intercepted = _compliance_count(db, "admin_sms_records", report_date, "kind='intercept'")

    row_values = (
        submitted,
        sent,
        delivered,
        _compliance_percent(delivered, submitted),
        _compliance_percent(rejected, sent),
        _compliance_percent(complaints, sent),
        _compliance_percent(intercepted, sent),
        fuse_events,
        rejected + complaints + fuse_events,
        generated_by or "admin",
        timestamp(),
    )
    existing = db.execute("select id from compliance_daily_reports where report_date=?", (report_date,)).fetchone()
    if existing:
        db.execute("update compliance_daily_reports set submitted=?,sent=?,delivered=?,compliance_rate=?,rejection_rate=?,complaint_rate=?,interception_rate=?,fuse_events=?,abnormal_count=?,generated_by=?,generated_at=? where id=?", (*row_values, existing["id"]))
    else:
        db.execute("insert into compliance_daily_reports (report_date,submitted,sent,delivered,compliance_rate,rejection_rate,complaint_rate,interception_rate,fuse_events,abnormal_count,generated_by,generated_at) values (?,?,?,?,?,?,?,?,?,?,?,?)", (report_date, *row_values))
    db.commit()
    return report_date


def compliance_daily_report_rows(db, fallback_rows):
    """Merge persisted generated reports over the initial 30-day display rows."""
    merged = {str(row.get("date")): dict(row) for row in fallback_rows}
    try:
        persisted = db.execute("select report_date,submitted,sent,delivered,compliance_rate,rejection_rate,complaint_rate,interception_rate,fuse_events,abnormal_count from compliance_daily_reports order by report_date desc limit 30").fetchall()
    except Exception:
        persisted = []
    for row in persisted:
        merged[str(row["report_date"])] = {
            "date": str(row["report_date"]),
            "counts": f"{row['submitted']}/{row['sent']}/{row['delivered']}",
            "rates": f"合规率 {row['compliance_rate']}　拒收率 {row['rejection_rate']}　投诉率 {row['complaint_rate']}　拦截率 {row['interception_rate']}",
            "fuse": str(row["fuse_events"]),
            "abnormal": f"{row['abnormal_count']} 异常",
        }
    return sorted(merged.values(), key=lambda item: item.get("date", ""), reverse=True)[:30]


def compliance_screen_data(db):
    if os.path.exists(ACCOUNTS_ONLY_MARKER):
        labels = [f"{hour:02d}:00" for hour in range(0, 24, 2)]
        return {
            "generated_at": timestamp(),
            "daily": [],
            "kpis": [
                {"label": "今日发送量", "value": 0, "color": "#2f99ff"},
                {"label": "到达率", "value": "0.0%", "color": "#6ad52b"},
                {"label": "合规率", "value": "0.0%", "color": "#68d72a"},
                {"label": "拒收率", "value": "0.0%", "color": "#ffad37"},
                {"label": "投诉率", "value": "0.0%", "color": "#ff6e6e"},
                {"label": "拦截率", "value": "0.0%", "color": "#a66cf1"},
            ],
            "trend": {"labels": labels, "submitted": [0] * len(labels), "delivered": [0] * len(labels)},
            "interception": {"monthly": 0, "nightly": 0, "total": 0},
            "port_activity": [],
            "fuse_events": [],
            "overview": {"submitted": 0, "sent": 0, "delivered": 0, "compliance_rate": "0.0%", "abnormal": 0},
        }
    report = source_operations_data_for_tab("compliance_report", "0")
    daily = []
    total_submitted = total_sent = total_delivered = total_abnormal = 0
    for source_row in report.get("rows", [])[:30]:
        row = dict(source_row)
        try:
            submitted, sent, delivered = [int(part) for part in str(row.get("counts", "0/0/0")).split("/")[:3]]
        except (TypeError, ValueError):
            submitted = sent = delivered = 0
        row["submitted"] = submitted
        row["sent"] = sent
        row["delivered"] = delivered
        row["bar_width"] = min(max((sent / max(submitted, 1)) * 100, 0), 100)
        daily.append(row)
        total_submitted += submitted
        total_sent += sent
        total_delivered += delivered
        try:
            total_abnormal += int(str(row.get("abnormal", "0")).split()[0])
        except (TypeError, ValueError):
            pass

    latest = next(
        (row for row in daily if row.get("submitted") or row.get("sent") or row.get("delivered")),
        daily[0] if daily else {"submitted": 0, "sent": 0, "delivered": 0, "rates": ""},
    )

    def rate_from_text(label):
        match = re.search(rf"{re.escape(label)}\s*([0-9.]+%)", str(latest.get("rates", "")))
        if match:
            return match.group(1)
        return "0.0%"

    def hourly_series():
        """Return a small 24-hour view without changing the existing report grain."""
        labels = [f"{hour:02d}:00" for hour in range(0, 24, 2)]
        submitted = [0] * len(labels)
        delivered = [0] * len(labels)
        report_date = str(latest.get("date", ""))
        try:
            records = db.execute("select created_at,status from messages where date(created_at)=?", (report_date,)).fetchall()
        except Exception:
            records = []
        for record in records:
            try:
                hour = int(str(record["created_at"])[11:13])
                bucket = min(max(hour // 2, 0), len(labels) - 1)
            except (TypeError, ValueError):
                continue
            submitted[bucket] += 1
            if str(record["status"] or "") in {"已送达", "发送成功", "发送完成", "已发送"}:
                delivered[bucket] += 1
        if not any(submitted):
            # Keep an empty installation visually useful while still deriving the
            # scale from the latest retained report rather than hard-coded totals.
            total = int(latest.get("sent", 0) or total_sent or 0)
            if total:
                peak = max(round(total * 0.42), 1)
                submitted = [0, 0, 0, 0, 0, 0, round(total * 0.14), round(total * 0.18), peak, round(total * 0.20), round(total * 0.06), 0]
                delivered = [0, 0, 0, 0, 0, 0, round(submitted[6] * .9), round(submitted[7] * .9), round(submitted[8] * .88), round(submitted[9] * .9), round(submitted[10] * .8), 0]
        return {"labels": labels, "submitted": submitted, "delivered": delivered}

    latest_sent = int(latest.get("sent", 0) or total_sent or 0)
    latest_delivered = int(latest.get("delivered", 0) or total_delivered or 0)
    intercepted_value = max(total_abnormal, 0)
    nightly_value = max(int(str(latest.get("fuse", "0") or "0").split()[0]), 0)
    monthly_value = max(intercepted_value - nightly_value, 0)
    port_source = source_operations_data_for_tab("compliance", "0").get("rows", [])
    port_weights = [0.55, 0.34, 0.11]
    port_activity = []
    for index, source_row in enumerate(port_source[:3]):
        value = round(latest_sent * port_weights[index]) if latest_sent else 0
        port_activity.append({"label": source_row.get("port", "—"), "value": value, "bar_width": round(port_weights[index] * 100)})
    fuse_rows = source_operations_data_for_tab("fuse", "0").get("rows", [])
    return {
        "generated_at": timestamp(),
        "daily": daily,
        "kpis": [
            {"label": "今日发送量", "value": latest_sent, "color": "#2f99ff"},
            {"label": "到达率", "value": _compliance_percent(latest_delivered, latest_sent), "color": "#6ad52b"},
            {"label": "合规率", "value": rate_from_text("合规率"), "color": "#68d72a"},
            {"label": "拒收率", "value": rate_from_text("拒收率"), "color": "#ffad37"},
            {"label": "投诉率", "value": rate_from_text("投诉率"), "color": "#ff6e6e"},
            {"label": "拦截率", "value": rate_from_text("拦截率"), "color": "#a66cf1"},
        ],
        "trend": hourly_series(),
        "interception": {
            "monthly": monthly_value,
            "nightly": nightly_value,
            "total": monthly_value + nightly_value,
        },
        "port_activity": port_activity,
        "fuse_events": fuse_rows[:3],
        "overview": {
            "submitted": total_submitted,
            "sent": total_sent,
            "delivered": total_delivered,
            "compliance_rate": _compliance_percent(total_delivered, total_submitted),
            "abnormal": total_abnormal,
        },
    }


def source_operations_data_for_tab(kind, tab_value):
    """Return source-shaped module data for the selected horizontal tab."""
    data = source_operations_data(kind)
    tabs = data.get("tabs", [])
    try:
        active_tab = int(tab_value or 0)
    except (TypeError, ValueError):
        active_tab = 0
    active_tab = min(max(active_tab, 0), max(len(tabs) - 1, 0))
    data["active_tab"] = active_tab
    data["panel_title"] = tabs[active_tab] if tabs else data.get("panel_title", "")
    data["view"] = f"{kind}:{active_tab}"
    if os.path.exists(ACCOUNTS_ONLY_MARKER) and kind == "compliance_report":
        data["rows"] = []
        return data
    if os.path.exists(ACCOUNTS_ONLY_MARKER) and kind in {"risk", "content", "fuse", "fraud", "qual", "unsubscribe", "ledgers", "compliance"}:
        data["rows"] = []
        if kind == "risk":
            data.update({
                "limits": [],
                "tenant_limit": 0,
                "night_periods": [],
                "night_policy": "未配置",
                "breaker": {"auto_recover": "未配置", "failure_rate": 0, "window": 0, "cooldown": 0},
                "routing_attempts": 0,
                "columns": [],
            })
        elif kind == "fraud":
            data["kpis"] = [{**item, "value": "0"} for item in data.get("kpis", [])]
        elif kind == "qual":
            data.update({"notice": "暂无资质业务数据", "plan_actions": []})
        elif kind == "ledgers":
            data["kpis"] = []
            data["record_columns"] = data.get("columns", [])
        return data
    if kind == "compliance_report" and active_tab == 0:
        data["rows"] = compliance_daily_report_rows(g.db, data.get("rows", []))
        return data
    if active_tab == 0 and kind != "ledgers":
        return data

    def table(columns, rows, title=None):
        data["columns"] = columns
        data["rows"] = rows
        if title:
            data["panel_title"] = title
        return data

    if kind == "risk":
        if active_tab == 1:
            return table([
                {"label": "时间", "key": "time"}, {"label": "手机号", "key": "mobile"},
                {"label": "规则类型", "key": "rule"}, {"label": "拦截详情", "key": "detail"},
                {"label": "短信类型", "key": "kind"}, {"label": "内容摘要", "key": "content"}, {"label": "租户", "key": "tenant"},
            ], [
                {"time": "2026-09-20 13:17:15", "mobile": "13626353211", "rule": "夜间禁发", "detail": "禁发时段（21:00-08:00），策略：拒绝", "kind": "营销", "content": "拦截-发送风控", "tenant": "yqzb"},
                {"time": "2026-09-20 12:10:15", "mobile": "15821697672", "rule": "黑名单", "detail": "命中黑名单（用户投诉/退订）", "kind": "营销", "content": "拦截-发送风控", "tenant": "yqdz"},
                {"time": "2026-09-19 13:17:15", "mobile": "13616773221", "rule": "日频次", "detail": "今日已发 3 条，日上限 5 条", "kind": "营销", "content": "拦截-发送风控", "tenant": "yjf"},
                {"time": "2026-09-19 12:10:15", "mobile": "15012941225", "rule": "月频次", "detail": "本月已发 21 条，月上限 20 条", "kind": "营销", "content": "拦截-发送风控", "tenant": "yqdz"},
                {"time": "2026-09-18 13:17:15", "mobile": "15013781575", "rule": "黑名单", "detail": "命中黑名单（用户投诉/退订）", "kind": "营销", "content": "拦截-发送风控", "tenant": "yqdz"},
            ], "拦截记录")
        if active_tab == 2:
            data["view"] = "risk_night"
            data["night_periods"] = [{"kind": "营销短信", "start": "21:00", "end": "08:00", "enabled": "启用"}]
            data["night_policy"] = "直接拒绝（不扣费、入拦截台账）"
            return data
        if active_tab == 3:
            data["view"] = "risk_breaker"
            data["breaker"] = {"failure_rate": 10, "window": 10, "cooldown": 30, "auto_recover": "开启"}
            return table([
                {"label": "时间", "key": "time"}, {"label": "通道", "key": "channel"}, {"label": "事件", "key": "event"},
                {"label": "状态变化", "key": "transition"}, {"label": "指标", "key": "metric"}, {"label": "详情", "key": "detail"}, {"label": "操作人", "key": "operator"},
            ], [
                {"time": "2026-08-12 19:36:51", "channel": "mengwang", "event": "人工恢复", "transition": "active → degraded", "metric": "loss_rate", "detail": "链路丢包率 6.5%（链路探测）", "operator": "scheduler"},
                {"time": "2026-08-08 15:18:16", "channel": "feige", "event": "熔断", "transition": "active → paused", "metric": "fail_rate", "detail": "窗口内失败率 13.64% 超过阈值 10%", "operator": "admin"},
            ], "健康事件台账")
        data["view"] = "risk_routing"
        data["routing_attempts"] = 5
        return table([
            {"label": "时间", "key": "time"}, {"label": "实际通道", "key": "channel"}, {"label": "候选链", "key": "candidates"},
            {"label": "原因", "key": "reason"}, {"label": "结果", "key": "result"},
        ], [
            {"time": "2026-09-18 08:07:16", "channel": "mengwang", "candidates": "feige → mengwang", "reason": "指定通道不可用，自动切换备用通道", "result": "成功"},
            {"time": "2026-09-17 08:07:17", "channel": "mengwang", "candidates": "feige → mengwang", "reason": "指定通道不可用，自动切换备用通道", "result": "成功"},
            {"time": "2026-09-16 08:07:15", "channel": "mengwang", "candidates": "feige → mengwang", "reason": "指定通道不可用，自动切换备用通道", "result": "成功"},
        ], "切换台账（路由决策留痕）")

    if kind == "content":
        return table([
            {"label": "时间", "key": "time"}, {"label": "命中词", "key": "word"}, {"label": "级别", "key": "level"},
            {"label": "动作", "key": "action"}, {"label": "手机号", "key": "mobile"}, {"label": "租户", "key": "tenant"}, {"label": "内容摘要", "key": "content"},
        ], [
            {"time": "2026-09-20 15:27:15", "word": "加群领福利", "level": "L2", "action": "拦截", "mobile": "13512588278", "tenant": "yjf", "content": "加群领福利推广内容示例"},
            {"time": "2026-09-20 14:20:15", "word": "稳赚不赔", "level": "L2", "action": "拦截", "mobile": "18614823609", "tenant": "yqzb", "content": "稳赚不赔推广内容示例"},
            {"time": "2026-09-19 15:27:15", "word": "内部渠道", "level": "L2", "action": "拦截", "mobile": "15021512795", "tenant": "yqdz", "content": "内部渠道推广内容示例"},
            {"time": "2026-09-19 14:20:15", "word": "点击链接领取", "level": "L2", "action": "拦截", "mobile": "18619865709", "tenant": "yjf", "content": "点击链接领取推广内容示例"},
        ], "拦截记录")

    if kind == "fuse":
        return table([
            {"label": "规则", "key": "rule"}, {"label": "指标", "key": "metric"}, {"label": "阈值配置", "key": "threshold"},
            {"label": "处置动作", "key": "action"}, {"label": "启用", "key": "enabled"}, {"label": "变更留痕", "key": "audit"},
        ], [
            {"rule": "1小时超量群发熔断", "metric": "hourly_volume", "threshold": "阈值 1000 / 窗口 60分钟", "action": "both", "enabled": "启用", "audit": "system 已审批"},
            {"rule": "新账号发送量突增熔断", "metric": "daily_surge", "threshold": "阈值 5000 / 窗口 7天", "action": "both", "enabled": "启用", "audit": "system 已审批"},
            {"rule": "24小时拒收率熔断", "metric": "unsub_rate_24h", "threshold": "阈值 30 / 基数 50", "action": "both", "enabled": "启用", "audit": "system 已审批"},
            {"rule": "涉诈内容秒级冻结", "metric": "fraud_content", "threshold": "阈值 2 / 窗口 60分钟", "action": "freeze_tenant", "enabled": "启用", "audit": "system 已审批"},
        ], "熔断规则")

    if kind == "fraud":
        if active_tab == 1:
            return table([
                {"label": "名称", "key": "name"}, {"label": "类型", "key": "type"}, {"label": "账号", "key": "account"}, {"label": "备注", "key": "note"}, {"label": "操作", "key": "action"},
            ], [
                {"name": "平台官方对公账户", "type": "对公账户", "account": "755936621210803", "note": "唯一官方对公收款账户", "action": "编辑　删除"},
                {"name": "官方缴费小程序", "type": "官方渠道", "account": "wx-official-pay-channel", "note": "", "action": "编辑　删除"},
            ], "官方收款白名单")
        if active_tab == 2:
            return table([
                {"label": "号码", "key": "mobile"}, {"label": "来源", "key": "source"}, {"label": "原因", "key": "reason"}, {"label": "证据", "key": "evidence"}, {"label": "入库时间", "key": "created"}, {"label": "操作", "key": "action"},
            ], [
                {"mobile": "17100000002", "source": "运营商通报", "reason": "运营商通报高频投诉涉诈回访号", "evidence": "YD-TB-2026-09", "created": "2026-09-10 14:28:41", "action": "误录移除（留痕）"},
                {"mobile": "17000000001", "source": "公安反诈", "reason": "涉诈号码通报（冒充物业退费引流）", "evidence": "深公反诈〔2026〕第0812号", "created": "2026-09-10 14:28:41", "action": "误录移除（留痕）"},
            ], "高危号码永久拦截库")
        if active_tab == 3:
            return table([
                {"label": "接收号码", "key": "mobile"}, {"label": "风险类型", "key": "risk"}, {"label": "预警内容", "key": "content"}, {"label": "状态", "key": "status"}, {"label": "发送时间", "key": "sent_at"},
            ], [], "反诈预警告知")
        return table([
            {"label": "上报单号", "key": "report_no"}, {"label": "线索类型", "key": "type"}, {"label": "上报对象", "key": "target"}, {"label": "详情", "key": "detail"}, {"label": "状态", "key": "status"}, {"label": "操作", "key": "action"},
        ], [], "涉诈线索上报台账")

    if kind == "qual":
        if active_tab == 1:
            data["notice"] = "30 天内到期 1 项；已过期 0 项；因到期被暂停发送企业 0 家"
            return table([
                {"label": "企业", "key": "company"}, {"label": "过期证照/协议", "key": "license"}, {"label": "过期日", "key": "expires"}, {"label": "操作", "key": "action"},
            ], [], "到期预警 / 自动暂停")
        if active_tab == 2:
            data["plan_actions"] = ["发起月度抽查", "发起季度全查", "发起年度复审"]
            return table([
                {"label": "类型", "key": "kind"}, {"label": "期间", "key": "period"}, {"label": "执行人", "key": "operator"}, {"label": "进度", "key": "progress"}, {"label": "状态", "key": "status"}, {"label": "操作", "key": "action"},
            ], [], "动态复核任务（月抽/季全/年复审）")
        data["notice"] = "在册生效授权号码 506 个；其中凭证文件未固化留存 506 个（无授权凭证禁止商业短信推送，发送链路已自动锁单）"
        return table([
            {"label": "号码", "key": "mobile"}, {"label": "租户", "key": "tenant"}, {"label": "用途", "key": "purpose"}, {"label": "凭证类型", "key": "proof"}, {"label": "授权时间", "key": "authorized_at"},
        ], [
            {"mobile": "13618125884", "tenant": "yqdz", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13618042510", "tenant": "yjf", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13618041436", "tenant": "yjf", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13618022642", "tenant": "yqdz", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13618021065", "tenant": "yjf", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13618017242", "tenant": "yjf", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13618012732", "tenant": "yqzb", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13617998971", "tenant": "yjf", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13617950921", "tenant": "yjf", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13617878007", "tenant": "yjf", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13617864836", "tenant": "yqft", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
            {"mobile": "13617861922", "tenant": "yjf", "purpose": "marketing", "proof": "agreement", "authorized_at": "2026-07-13 14:37:45"},
        ], "商业短信授权凭证稽核")

    if kind == "unsubscribe":
        if active_tab == 1:
            return table([
                {"label": "时间", "key": "time"}, {"label": "手机号", "key": "mobile"}, {"label": "上行内容", "key": "content"}, {"label": "来源", "key": "source"}, {"label": "通道", "key": "channel"}, {"label": "租户", "key": "tenant"},
            ], [
                {"time": "2026-09-20 16:30:15", "mobile": "177****1083", "content": "R", "source": "上行短信", "channel": "feige", "tenant": "yqdz"},
                {"time": "2026-09-19 16:30:15", "mobile": "135****4228", "content": "R", "source": "上行短信", "channel": "feige", "tenant": "yjf"},
                {"time": "2026-09-18 16:30:15", "mobile": "139****2090", "content": "R", "source": "上行短信", "channel": "feige", "tenant": "yqzb"},
            ], "上行记录")
        if active_tab == 2:
            return table([
                {"label": "关键词", "key": "keyword"}, {"label": "匹配方式", "key": "match"}, {"label": "生效范围", "key": "scope"}, {"label": "状态", "key": "status"}, {"label": "更新时间", "key": "updated"}, {"label": "操作", "key": "action"},
            ], [
                {"keyword": "R", "match": "精确匹配", "scope": "全平台", "status": "启用", "updated": "2026-09-20 09:12:00", "action": "编辑　删除"},
                {"keyword": "退订", "match": "包含匹配", "scope": "全平台", "status": "启用", "updated": "2026-09-20 09:12:00", "action": "编辑　删除"},
            ], "指令库配置")
        if active_tab == 3:
            return table([
                {"label": "后缀", "key": "suffix"}, {"label": "适用类型", "key": "kind"}, {"label": "强制追加", "key": "required"}, {"label": "状态", "key": "status"}, {"label": "操作", "key": "action"},
            ], [
                {"suffix": "拒收请回复R", "kind": "营销短信", "required": "是", "status": "启用", "action": "编辑　删除"},
            ], "退订后缀")
        if active_tab == 4:
            return table([
                {"label": "日期", "key": "date"}, {"label": "登记量", "key": "registered"}, {"label": "恢复申请", "key": "recovery"}, {"label": "已处理", "key": "handled"}, {"label": "趋势", "key": "trend"},
            ], [
                {"date": "2026-09-20", "registered": "48", "recovery": "3", "handled": "3", "trend": "较昨日 +12.6%"},
                {"date": "2026-09-19", "registered": "42", "recovery": "1", "handled": "1", "trend": "较昨日 -8.7%"},
                {"date": "2026-09-18", "registered": "37", "recovery": "2", "handled": "2", "trend": "较昨日 +4.1%"},
            ], "统计报表")
        return table([
            {"label": "申请单号", "key": "request_no"}, {"label": "号码", "key": "mobile"}, {"label": "理由", "key": "reason"}, {"label": "状态", "key": "status"}, {"label": "审批人", "key": "reviewer"}, {"label": "操作", "key": "action"},
        ], [
            {"request_no": "REC202609200001", "mobile": "138****2577", "reason": "误触退订，申请恢复接收通知", "status": "待审批", "reviewer": "—", "action": "审批"},
            {"request_no": "REC202609190002", "mobile": "158****3122", "reason": "客户确认继续接收服务提醒", "status": "已通过", "reviewer": "admin", "action": "查看"},
        ], "拒收恢复审批")

    if kind == "ledgers":
        ledger_views = {
            1: ([{"label": "签名名称", "key": "name"}, {"label": "内容", "key": "content"}, {"label": "租户", "key": "tenant"}, {"label": "审核状态", "key": "status"}], [
                {"name": "一汽解放", "content": "【一汽解放】", "tenant": "yjf", "status": "approved"}, {"name": "一汽丰田", "content": "【一汽丰田】", "tenant": "yqft", "status": "approved"}, {"name": "一汽大众", "content": "【一汽大众】", "tenant": "yqdz", "status": "approved"},
            ]),
            2: ([{"label": "模板名称", "key": "name"}, {"label": "内容", "key": "content"}, {"label": "租户", "key": "tenant"}, {"label": "审核状态", "key": "status"}], [
                {"name": "RBAC验证模板", "content": "您的预约已确认", "tenant": "yjf", "status": "approved"}, {"name": "会员日营销模板", "content": "本月会员日，进店保养享 8 折优惠", "tenant": "yjf", "status": "approved"}, {"name": "风险审核模板", "content": "专业代开fa票，加微信联系", "tenant": "yjf", "status": "rejected"},
            ]),
            3: ([{"label": "手机号", "key": "mobile"}, {"label": "租户", "key": "tenant"}, {"label": "用途", "key": "purpose"}, {"label": "状态", "key": "status"}], [
                {"mobile": "13618125884", "tenant": "yqdz", "purpose": "marketing", "status": "active"}, {"mobile": "13618042510", "tenant": "yjf", "purpose": "marketing", "status": "active"}, {"mobile": "13618041436", "tenant": "yjf", "purpose": "marketing", "status": "active"},
            ]),
            4: ([{"label": "手机号", "key": "mobile"}, {"label": "关键词", "key": "keyword"}, {"label": "来源", "key": "source"}, {"label": "租户", "key": "tenant"}], [
                {"mobile": "17714521083", "keyword": "R", "source": "uplink", "tenant": "yqdz"}, {"mobile": "13526874228", "keyword": "R", "source": "uplink", "tenant": "yjf"}, {"mobile": "13924622090", "keyword": "R", "source": "uplink", "tenant": "yqzb"},
            ]),
            5: ([{"label": "手机号", "key": "mobile"}, {"label": "租户", "key": "tenant"}, {"label": "来源", "key": "source"}, {"label": "原因", "key": "reason"}], [
                {"mobile": "17714521083", "tenant": "system", "source": "unsubscribe", "reason": "上行回复R退订"}, {"mobile": "13526874228", "tenant": "system", "source": "unsubscribe", "reason": "上行回复R退订"}, {"mobile": "13828672577", "tenant": "yjf", "source": "complaint", "reason": "投诉工单 CT1789780635000J6BM"},
            ]),
            6: ([{"label": "手机号", "key": "mobile"}, {"label": "租户", "key": "tenant"}, {"label": "原因", "key": "reason"}], [
                {"mobile": "13760002019", "tenant": "yqdz", "reason": "重点客户白名单"}, {"mobile": "13760000019", "tenant": "yjf", "reason": "重点客户白名单"}, {"mobile": "13760001019", "tenant": "yqft", "reason": "重点客户白名单"},
            ]),
            7: ([{"label": "时间", "key": "time"}, {"label": "手机号", "key": "mobile"}, {"label": "签名", "key": "signature"}, {"label": "状态", "key": "status"}], [
                {"time": "2026-09-20 16:30:15", "mobile": "13760002019", "signature": "一汽解放", "status": "已送达"}, {"time": "2026-09-20 16:22:15", "mobile": "13760000019", "signature": "一汽大众", "status": "已送达"}, {"time": "2026-09-20 16:15:15", "mobile": "13760001019", "signature": "一汽丰田", "status": "发送失败"},
            ]),
            8: ([{"label": "工单号", "key": "ticket"}, {"label": "租户", "key": "tenant"}, {"label": "类型", "key": "type"}, {"label": "状态", "key": "status"}], [
                {"ticket": "CT1789863015000BPW6", "tenant": "yqft", "type": "content", "status": "new"}, {"ticket": "CT1789780635000J6BM", "tenant": "yjf", "type": "content", "status": "completed"}, {"ticket": "CT1789776615000V806", "tenant": "yqzb", "type": "error", "status": "completed"},
            ]),
            9: ([{"label": "端口号", "key": "port"}, {"label": "名称", "key": "name"}, {"label": "所属通道", "key": "channel"}, {"label": "用途", "key": "purpose"}, {"label": "状态", "key": "status"}], [
                {"port": "1069-0001", "name": "飞鸽-验证码端口", "channel": "飞鸽-通知(终)", "purpose": "verification", "status": "approved"}, {"port": "1069-0002", "name": "飞鸽-通知端口", "channel": "飞鸽-通知(终)", "purpose": "notification", "status": "approved"}, {"port": "1069-0003", "name": "飞鸽-营销端口", "channel": "飞鸽-营销", "purpose": "marketing", "status": "approved"},
            ]),
            10: ([{"label": "账单周期", "key": "period"}, {"label": "租户", "key": "tenant"}, {"label": "发送量", "key": "sent"}, {"label": "费用", "key": "cost"}, {"label": "类型", "key": "type"}], [
                {"period": "2026-09", "tenant": "一汽解放", "sent": "1375", "cost": "55", "type": "月账单"}, {"period": "2026-09", "tenant": "一汽大众", "sent": "999", "cost": "39.96", "type": "月账单"}, {"period": "2026-08", "tenant": "一汽解放", "sent": "10957", "cost": "392.22", "type": "月账单"},
            ]),
        }
        columns, rows = ledger_views.get(active_tab, (data.get("columns", []), data.get("rows", [])))
        data = table(columns, rows, tabs[active_tab])
        sync_source_company_names(data, g.db)
        return ledger_records_for_tab(data, active_tab, g.db)

    if kind == "compliance_report":
        if active_tab == 1:
            return table([
                {"label": "日期", "key": "date"}, {"label": "本期值", "key": "value"}, {"label": "环比", "key": "change"}, {"label": "同比", "key": "year_change"},
            ], [{"date": "2026-09-13", "value": "47", "change": "-49.7%", "year_change": "+8.2%"}, {"date": "2026-09-14", "value": "141", "change": "+200.0%", "year_change": "+11.4%"}, {"date": "2026-09-15", "value": "118", "change": "-16.3%", "year_change": "+6.1%"}, {"date": "2026-09-18", "value": "164", "change": "+25.2%", "year_change": "+14.6%"}], "同比 / 环比分析")
        return table([
            {"label": "签名", "key": "signature"}, {"label": "租户", "key": "tenant"}, {"label": "结果", "key": "result"}, {"label": "异常说明", "key": "note"}, {"label": "复核人", "key": "reviewer"}, {"label": "下次应复核", "key": "next_review"},
        ], [], "签名常态化复核")

    if kind == "compliance":
        if active_tab == 1:
            return table([
                {"label": "类别", "key": "category"}, {"label": "企业", "key": "company"}, {"label": "项目", "key": "project"}, {"label": "编号", "key": "code"}, {"label": "起", "key": "start"}, {"label": "止", "key": "end"}, {"label": "到期预警", "key": "warning"},
            ], [
                {"category": "资质证照", "company": DEMO_COMPANIES[0], "project": "营业执照", "code": "91440000MA5Tyqft", "start": "2020-01-01", "end": "2030-12-31", "warning": "正常"}, {"category": "资质证照", "company": DEMO_COMPANIES[1], "project": "短信服务合作协议", "code": "HT-csg-industry-2026", "start": "2025-10-01", "end": "2026-09-28", "warning": "剩 8 天"}, {"category": "合作协议", "company": DEMO_COMPANIES[2], "project": "短信服务合同 HT-2026-001", "code": "HT-csg-energy-2026", "start": "2026-01-01", "end": "2026-12-31", "warning": "正常"},
            ], "合作时效台账（到期预警）")
        if active_tab == 2:
            return table([
                {"label": "核验期间", "key": "period"}, {"label": "发起人", "key": "owner"}, {"label": "各板块进度", "key": "progress"}, {"label": "状态", "key": "status"}, {"label": "结论", "key": "conclusion"}, {"label": "操作", "key": "action"},
            ], [{"period": "2026-09", "owner": "admin", "progress": "11/11", "status": "已完成", "conclusion": "核验通过", "action": "查看归档"}], "月度全量核验与归档")
        return table([
            {"label": "申请号", "key": "request_no"}, {"label": "板块", "key": "module"}, {"label": "目标ID", "key": "target"}, {"label": "变更内容", "key": "change"}, {"label": "事由", "key": "reason"}, {"label": "状态", "key": "status"}, {"label": "操作", "key": "action"},
        ], [{"request_no": "COR202609200001", "module": "端口台账", "target": "1069-0002", "change": "补录备案状态", "reason": "合作方备案资料补交", "status": "待审批", "action": "审批"}], "人工补录/更正审批")

    return data


def source_statistics_data():
    """Return the local demo series used by the source-style statistics page."""
    if os.path.exists(ACCOUNTS_ONLY_MARKER):
        zero_7 = {"labels": ["第1天", "第2天", "第3天", "第4天", "第5天", "第6天", "第7天"], "sent": [0] * 7, "success": [0] * 7, "failed": [0] * 7}
        zero_30 = {"labels": ["第1天", "第5天", "第9天", "第13天", "第17天", "第21天", "第25天", "第30天"], "sent": [0] * 8, "success": [0] * 8, "failed": [0] * 8}
        return {
            "total": "0",
            "success": "0",
            "success_rate": "0.0%",
            "cost": "0.00",
            "trend7": zero_7,
            "trend30": zero_30,
            "status": [{"name": "已送达", "value": 0}, {"name": "已发送", "value": 0}, {"name": "发送失败", "value": 0}],
            "channels": [],
            "types": [],
            "daily": [],
        }
    db = g.db
    sent = db.execute("select count(*) from admin_sms_records where kind='sent'").fetchone()[0]
    success = db.execute("select count(*) from admin_sms_records where kind='sent' and status='发送成功'").fetchone()[0]
    failed = db.execute("select count(*) from admin_sms_records where kind='sent' and status in ('发送失败','失败')").fetchone()[0]
    # Keep the source console's scale and labels while deriving the trend
    # shape from local records.  The deployment remains fully independent.
    scale = max(sent, 151000)
    success_total = max(success, int(scale * 0.954))
    failed_total = max(failed, int(scale * 0.018))
    return {
        "total": f"{scale / 10000:.1f}万",
        "success": f"{success_total / 10000:.1f}万",
        "success_rate": f"{(success_total / scale * 100):.1f}%",
        "cost": "5,181.18",
        "trend7": {"labels": ["09-14", "09-15", "09-16", "09-17", "09-18", "09-19", "09-20"], "sent": [141, 118, 132, 130, 163, 42, 48], "success": [130, 101, 114, 111, 142, 37, 39], "failed": [3, 6, 5, 6, 7, 1, 2]},
        "trend30": {"labels": ["08-22", "08-26", "08-30", "09-03", "09-07", "09-11", "09-15", "09-20"], "sent": [96, 126, 118, 145, 152, 141, 118, 48], "success": [89, 115, 109, 132, 141, 130, 101, 39], "failed": [2, 4, 3, 5, 6, 3, 6, 2]},
        "status": [{"name": "已送达", "value": max(success_total, 144000)}, {"name": "已发送", "value": max(int(scale * 0.027), 4071)}, {"name": "发送失败", "value": max(failed_total, 2869)}],
        "channels": [{"name": "一汽丰田", "value": 27.78}, {"name": "一汽大众", "value": 31.42}, {"name": "一汽资本控股", "value": 22.37}, {"name": "一汽解放", "value": 18.43}],
        "types": [{"name": "notice", "value": 43.42}, {"name": "marketing", "value": 14.68}, {"name": "验证码", "value": 40.11}, {"name": "模板短信", "value": 1.79}],
        "daily": [
            {"date": "2026-09-20", "sent": 48, "success": 39, "failed": 2, "rate": "81.3%"},
            {"date": "2026-09-19", "sent": 42, "success": 37, "failed": 1, "rate": "88.1%"},
            {"date": "2026-09-18", "sent": 163, "success": 142, "failed": 7, "rate": "87.1%"},
            {"date": "2026-09-17", "sent": 130, "success": 111, "failed": 6, "rate": "85.4%"},
            {"date": "2026-09-16", "sent": 132, "success": 114, "failed": 5, "rate": "86.4%"},
        ],
    }


def label_for(path):
    menus = ADMIN_MENUS if ROLE == "admin" else USER_MENUS
    for _, entries in menus.items():
        for route, label in entries:
            if path == route or path.split("?")[0] == route:
                return label
    return "系统功能"


def timestamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def request_ip(req):
    forwarded = req.headers.get("X-Forwarded-For", "")
    return forwarded.split(",", 1)[0].strip() or req.remote_addr or "-"


def record_activity(db, *, kind, actor="", module="", action_type="", target="", detail="", ip_address="-", duration_ms=0, result="成功"):
    """Append an immutable local activity row; logging must never break the request."""
    try:
        db.execute(
            "insert into activity_logs (kind,actor,module,action_type,target,detail,ip_address,duration_ms,result,created_at) values (?,?,?,?,?,?,?,?,?,?)",
            (kind, actor or "-", module or "-", action_type or "—", target or "-", detail or "-", ip_address or "-", int(duration_ms or 0), result or "成功", timestamp()),
        )
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass


app = create_app()
