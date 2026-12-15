from django.urls import include, re_path

from control.views import http_error, website

urlpatterns = [
    re_path(r"^api/v1/", include("control.urls")),
    re_path(r"^(?P<path>.*)$", website),
]
handler400 = http_error
handler403 = http_error
handler404 = http_error
handler500 = http_error
