from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("repos", views.MonitoredRepoViewSet, basename="monitored-repo")
router.register("channels", views.NotificationChannelViewSet, basename="notification-channel")
router.register("notifications", views.InAppNotificationViewSet, basename="in-app-notification")

urlpatterns = router.urls
