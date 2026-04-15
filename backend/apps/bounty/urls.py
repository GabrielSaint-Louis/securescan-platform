from django.urls import path

from . import views

urlpatterns = [
    path("me/", views.my_bounty, name="bounty-me"),
    path("leaderboard/", views.leaderboard, name="bounty-leaderboard"),
    path("me/history/", views.my_history, name="bounty-history"),
]
