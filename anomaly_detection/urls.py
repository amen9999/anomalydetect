from django.urls import path

from logs import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('add-log/', views.add_log, name='add-log'),
]
