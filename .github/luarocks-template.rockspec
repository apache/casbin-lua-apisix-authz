package = "apisix-authz"
source = {
   url = "git+https://github.com/apache/casbin-lua-apisix-authz.git",
}
description = {
   summary = "An authorization plugin for Apache APISIX based on Casbin",
   detailed = "An authorization plugin for Apache APISIX based on Casbin, supporting access control models like ACL, RBAC, ABAC",
   homepage = "https://github.com/apache/casbin-lua-apisix-authz",
   license = "Apache License 2.0",
   maintainer = "admin@casbin.org"
}
dependencies = {
   "lua >= 5.1",
   "casbin >= 1.16.1"
}
build = {
   type = "builtin",
   modules = {
      ["apisix-authz"] = "apisix-authz.lua"
   }
}
