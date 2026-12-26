package com.darkshield.security;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.util.AttributeSet;
import android.view.View;

/**
 * Dependency-free ring that shows the idle shield, the scan progress or the
 * final heuristic score. It is visual only; the scanner remains the source of truth.
 */
public final class ScanProgressView extends View {
    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint progressPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint valuePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint captionPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF arc = new RectF();
    private final Drawable shield;
    private int percent;
    private String value = "";
    private String caption = "";

    public ScanProgressView(Context context, AttributeSet attrs) {
        super(context, attrs);
        shield = context.getDrawable(R.drawable.ic_shield);

        trackPaint.setStyle(Paint.Style.STROKE);
        trackPaint.setStrokeWidth(dp(10));
        trackPaint.setColor(context.getColor(R.color.outline));

        progressPaint.setStyle(Paint.Style.STROKE);
        progressPaint.setStrokeWidth(dp(10));
        progressPaint.setStrokeCap(Paint.Cap.ROUND);

        valuePaint.setTextAlign(Paint.Align.CENTER);
        valuePaint.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        valuePaint.setColor(context.getColor(R.color.text_primary));
        valuePaint.setTextSize(dp(44));

        captionPaint.setTextAlign(Paint.Align.CENTER);
        captionPaint.setColor(context.getColor(R.color.text_muted));
        captionPaint.setTextSize(dp(13));
        showIdle();
    }

    /** Shows the shield, used while there is no scan or result. */
    public void showIdle() {
        show(0, "", "", R.color.accent, "Nenhum resultado disponível");
    }

    public void setPercent(int newPercent) {
        int bounded = Math.max(0, Math.min(100, newPercent));
        show(bounded, bounded + "%", "analisado", R.color.accent_text,
                "Progresso da verificação: " + bounded + " por cento");
    }

    public int getPercent() {
        return percent;
    }

    public void showScore(int score, int colorResource) {
        int bounded = Math.max(0, Math.min(100, score));
        show(bounded, String.valueOf(bounded), "de 100 pontos", colorResource,
                "Pontuação heurística: " + bounded + " de 100");
    }

    private void show(int newPercent, String newValue, String newCaption,
                      int colorResource, String description) {
        percent = newPercent;
        value = newValue;
        caption = newCaption;
        progressPaint.setColor(getContext().getColor(colorResource));
        setContentDescription(description);
        invalidate();
    }

    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float centerX = getWidth() / 2f;
        float centerY = getHeight() / 2f;
        float radius = Math.min(getWidth(), getHeight()) / 2f - dp(6);
        arc.set(centerX - radius, centerY - radius, centerX + radius, centerY + radius);
        canvas.drawArc(arc, 0f, 360f, false, trackPaint);
        if (percent > 0) {
            canvas.drawArc(arc, -90f, percent * 3.6f, false, progressPaint);
        }

        if (value.isEmpty()) {
            if (shield != null) {
                int half = (int) (radius * 0.55f);
                shield.setBounds((int) centerX - half, (int) centerY - half,
                        (int) centerX + half, (int) centerY + half);
                shield.draw(canvas);
            }
            return;
        }
        canvas.drawText(value, centerX, centerY + dp(10), valuePaint);
        canvas.drawText(caption, centerX, centerY + dp(32), captionPaint);
    }

    private float dp(float size) {
        return size * getResources().getDisplayMetrics().density;
    }
}
