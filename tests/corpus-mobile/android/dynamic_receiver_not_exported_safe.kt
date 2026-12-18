import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import androidx.core.content.ContextCompat

fun registerInternalReceiver(ctx: Context, receiver: BroadcastReceiver) {
    ContextCompat.registerReceiver(
        ctx,
        receiver,
        IntentFilter("com.example.wallet.SYNC_TOKEN"),
        ContextCompat.RECEIVER_NOT_EXPORTED
    )
    ctx.registerReceiver(
        receiver,
        IntentFilter("com.example.wallet.PARTNER_SYNC"),
        "com.example.wallet.permission.PARTNER_SYNC",
        null,
        Context.RECEIVER_EXPORTED
    )
}
