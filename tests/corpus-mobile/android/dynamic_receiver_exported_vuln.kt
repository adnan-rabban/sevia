import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import androidx.core.content.ContextCompat

fun registerSyncReceiver(ctx: Context, receiver: BroadcastReceiver) {
    ContextCompat.registerReceiver(
        ctx,
        receiver,
        IntentFilter("com.example.wallet.SYNC_TOKEN"),
        ContextCompat.RECEIVER_EXPORTED
    )
}
