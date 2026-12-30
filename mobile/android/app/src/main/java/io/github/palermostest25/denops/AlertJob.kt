package io.github.palermostest25.denops

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import kotlin.concurrent.thread

/** Checks for new alerts about every 15 minutes, or when Android next allows it. The server decides what is worth telling. */
class AlertJob : JobService() {
    override fun onStartJob(p: JobParameters): Boolean {
        thread {
            runCatching { check(this) }
            jobFinished(p, false)
        }
        return true
    }

    override fun onStopJob(p: JobParameters) = false

    companion object {
        fun schedule(c: Context) {
            val jobs = c.getSystemService(JobScheduler::class.java)
            if (jobs.getPendingJob(1) == null) jobs.schedule(JobInfo.Builder(1, ComponentName(c, AlertJob::class.java)).setPeriodic(15 * 60_000L).setPersisted(true).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build())
        }

        @Synchronized
        fun check(c: Context) {
            val store = Store(c)
            if (store.token == null) return
            val r = Api.call(store, "/api/alerts?after=${store.last}")
            val list = r.getJSONArray("alerts")
            val notes = c.getSystemService(NotificationManager::class.java)
            notes.createNotificationChannel(NotificationChannel("alerts", "Alerts", NotificationManager.IMPORTANCE_HIGH))
            for (i in 0 until list.length()) {
                val a = list.getJSONObject(i)
                val link = a.optString("link", "#overview")
                val open = PendingIntent.getActivity(c, a.getInt("id"), Intent(c, MainActivity::class.java).putExtra("link", link), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
                // The same incident reuses its notification, so a recovery replaces the alarm.
                notes.notify(link, 1, Notification.Builder(c, "alerts").setSmallIcon(R.drawable.ic_note).setColor(c.getColor(R.color.accent)).setContentTitle(a.optString("title")).setContentText(a.optString("text"))
                    .setStyle(Notification.BigTextStyle().bigText(a.optString("text"))).setWhen((a.getDouble("at") * 1000).toLong()).setShowWhen(true).setAutoCancel(true).setContentIntent(open).build())
            }
            store.last = r.getLong("last")
        }
    }
}
