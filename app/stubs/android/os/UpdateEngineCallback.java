package android.os;

/** コンパイル専用のスタブ（UpdateEngine.java の説明を参照）。 */
public abstract class UpdateEngineCallback {
    public UpdateEngineCallback() {}
    public abstract void onStatusUpdate(int status, float percent);
    public abstract void onPayloadApplicationComplete(int errorCode);
}
