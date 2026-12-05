"""集中维护与 Core 0.0.8 系列诊断接口的依赖。"""

from cloud_idaas.core.http._diagnostics import call_external, copy_http_error, read_credential_source

__all__ = ["call_external", "copy_http_error", "read_credential_source"]
