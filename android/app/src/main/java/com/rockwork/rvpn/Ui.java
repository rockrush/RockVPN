package com.rockwork.rvpn;

import android.app.Activity;
import android.graphics.Insets;
import android.os.Build;
import android.view.View;
import android.view.WindowInsets;

/** Small UI helpers shared by the activities. */
final class Ui {
	private Ui() {}

	/**
	 * Keep content out of the status bar, navigation bar and display cutout.
	 * API 35+ enforces edge-to-edge, so consume the system bar insets as padding.
	 */
	static void fitSystemBars(Activity activity, View root) {
		if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
			activity.getWindow().setDecorFitsSystemWindows(false);
			root.setOnApplyWindowInsetsListener((v, insets) -> {
				Insets bars = insets.getInsets(
						WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
				v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
				return insets;
			});
			root.requestApplyInsets();
		}
		// API 21-29: the default decor already reserves space for system bars.
	}
}
